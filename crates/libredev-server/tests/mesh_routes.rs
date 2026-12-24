//! Integration tests for the mesh coordination HTTP surface (spec 08,
//! ledger A14): flag gating, auth rejection, the relay map (JSON and SSE),
//! the coordinate WebSocket bridge onto `libredev_mesh::Coordinator`, and
//! the relay-token mint seam (fork decision F3).

use std::{
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::Duration,
};

use axum::Router;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use futures_util::{SinkExt, StreamExt};
use http::{
    HeaderValue,
    header::{AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE},
};
use libredev_mesh::{
    Coordinator, InMemoryStore, Node, RelayTokenClaims, coordinator::AllowAllPolicy, framing,
    protocol as pb,
};
use libredev_server::{
    AppState,
    authn::{
        AuthService, InMemoryAuthStore,
        store::{Amr, AuthMethod, AuthStore, Role},
    },
    mesh::{
        MeshService, RELAY_MAP_CACHE_CONTROL, RELAY_WS_PATH, RelayTokenError, RelayTokenMinter,
        UnconfiguredRelayTokenMinter,
    },
    router::api_router_with_auth,
};
use tokio::{net::TcpListener, task::JoinHandle};
use tokio_tungstenite::{
    MaybeTlsStream, WebSocketStream,
    tungstenite::{
        Message, client::IntoClientRequest, error::Error as WsError,
        handshake::client::Response as WsResponse,
    },
};
use uuid::Uuid;

const SESSION_NONCE: [u8; 32] = [9_u8; 32];

fn config(mesh_enabled: bool, relay_enabled: bool) -> libredev_config::Deployment {
    let mut config = libredev_config::Deployment::default();
    config.mesh.enable = mesh_enabled;
    config.relay.enable = relay_enabled;
    config.access_url =
        Some(url::Url::parse("http://control.example:3001/").expect("control plane access url"));
    config.relay.region_id = Some("7".to_owned());
    config.relay.region_code = Some("lax".to_owned());
    config
}

struct Fixture {
    addr: SocketAddr,
    session_token: String,
    user_id: Uuid,
    coordinator: Option<Coordinator>,
    server: JoinHandle<()>,
}

impl Fixture {
    async fn start(mesh_enabled: bool, relay_enabled: bool, service: MeshService) -> Self {
        let config = config(mesh_enabled, relay_enabled);
        let store = Arc::new(InMemoryAuthStore::new());
        let auth = AuthService::with_store(store.clone(), &config);
        let user = store
            .create_user("ada@example.com", "ada", "not-a-password-hash", Role::Owner)
            .await
            .expect("create user");
        let issued = auth
            .issue_session(&user, AuthMethod::Password, Amr::PWD, false)
            .await
            .expect("issue session");
        let coordinator = service.coordinator();
        let state = AppState::new(config).with_mesh_service(Arc::new(service));
        let app = Router::new()
            .nest("/api/v1", api_router_with_auth(&state, auth))
            .with_state(state);
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind test listener");
        let addr = listener.local_addr().expect("test listener address");
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        Self {
            addr,
            session_token: issued.token,
            user_id: user.id,
            coordinator,
            server,
        }
    }

    fn http(&self, path_and_query: &str) -> String {
        format!("http://{}{path_and_query}", self.addr)
    }

    fn ws(&self, path_and_query: &str) -> String {
        format!("ws://{}{path_and_query}", self.addr)
    }

    fn coordinate_url(&self, session_nonce: Option<&str>) -> String {
        let nonce =
            session_nonce.map_or_else(String::new, |nonce| format!("&session_nonce={nonce}"));
        self.ws(&format!(
            "/api/v1/mesh/coordinate?libredev_session_token={}{}",
            self.session_token, nonce
        ))
    }

    fn get(&self, path: &str) -> reqwest::RequestBuilder {
        reqwest::Client::new()
            .get(self.http(path))
            .bearer_auth(&self.session_token)
    }

    fn post_json(&self, path: &str, body: &serde_json::Value) -> reqwest::RequestBuilder {
        reqwest::Client::new()
            .post(self.http(path))
            .bearer_auth(&self.session_token)
            .json(body)
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        self.server.abort();
    }
}

type ClientSocket = WebSocketStream<MaybeTlsStream<tokio::net::TcpStream>>;

fn ws_request(url: &str, subprotocol: Option<&str>) -> http::Request<()> {
    // A typed `http::Request<()>` reaches tungstenite verbatim, so the
    // mandatory Upgrade/Key/Version headers must come from the URL-string
    // builder before the subprotocol can be layered on.
    let request = url.into_client_request().expect("build websocket request");
    match subprotocol {
        Some(subprotocol) => {
            let (mut parts, body) = request.into_parts();
            parts.headers.append(
                "sec-websocket-protocol",
                http::HeaderValue::from_str(subprotocol).expect("subprotocol header value"),
            );
            http::Request::from_parts(parts, body)
        }
        None => request,
    }
}

async fn connect(
    url: &str,
    subprotocol: Option<&str>,
) -> Result<(ClientSocket, WsResponse), WsError> {
    tokio::time::timeout(
        Duration::from_secs(5),
        tokio_tungstenite::connect_async(ws_request(url, subprotocol)),
    )
    .await
    .expect("WebSocket connect timeout")
}

async fn connect_with_bearer(
    url: &str,
    bearer: &str,
) -> Result<(ClientSocket, WsResponse), WsError> {
    let (mut parts, body) = ws_request(url, Some(framing::SUBPROTOCOL)).into_parts();
    parts.headers.insert(
        AUTHORIZATION,
        HeaderValue::from_str(&format!("Bearer {bearer}")).expect("bearer header"),
    );
    tokio::time::timeout(
        Duration::from_secs(5),
        tokio_tungstenite::connect_async(http::Request::from_parts(parts, body)),
    )
    .await
    .expect("WebSocket connect timeout")
}

/// Asserts a WebSocket dial was rejected with the given status whose error
/// body contains `needle` (the spec-17 envelope).
async fn expect_ws_rejection(url: &str, status: http::StatusCode, needle: &str) {
    match connect(url, Some(framing::SUBPROTOCOL)).await {
        Err(WsError::Http(response)) => {
            assert_eq!(response.status(), status, "rejection status for {url}");
            let body = response.body().clone().unwrap_or_default();
            let text = String::from_utf8_lossy(&body);
            assert!(
                text.contains(needle),
                "rejection body {text:?} must contain {needle:?}"
            );
        }
        Err(other) => panic!("expected HTTP {status} for {url}, got {other}"),
        Ok((mut socket, _)) => {
            let _ = socket.close(None).await;
            panic!("expected HTTP {status} for {url}, got a WebSocket upgrade");
        }
    }
}

async fn next_message(socket: &mut ClientSocket) -> Message {
    tokio::time::timeout(Duration::from_secs(5), socket.next())
        .await
        .expect("WebSocket message timeout")
        .expect("WebSocket stream ended")
        .expect("WebSocket message error")
}

async fn next_frame(socket: &mut ClientSocket) -> pb::CoordResponse {
    let message = next_message(socket).await;
    let Message::Binary(bytes) = message else {
        panic!("expected a binary coordination frame, got {message:?}");
    };
    framing::decode_response(&bytes).expect("decode coordination response frame")
}

/// Reads coordination frames until one satisfies `predicate`, failing after
/// a bounded number of frames so a wrong stream shape still fails fast.
async fn read_until(
    socket: &mut ClientSocket,
    what: &str,
    predicate: impl Fn(&pb::CoordResponse) -> bool,
) -> pb::CoordResponse {
    for _ in 0..16 {
        let frame = next_frame(socket).await;
        if predicate(&frame) {
            return frame;
        }
    }
    panic!("no {what} within the first 16 coordination frames");
}

async fn send_request(socket: &mut ClientSocket, request: pb::CoordRequest) {
    let encoded = framing::encode_request(&request).expect("encode coordination request");
    socket
        .send(Message::Binary(encoded.into()))
        .await
        .expect("send coordination request");
}

fn frame_is_init_of(frame: &pb::CoordResponse, node_id: &str) -> bool {
    matches!(
        frame.msg.as_ref(),
        Some(pb::coord_response::Msg::Init(init)) if init.node_id == node_id
    )
}

fn is_refreshed(frame: &pb::CoordResponse) -> bool {
    matches!(
        frame.msg.as_ref(),
        Some(pb::coord_response::Msg::Refreshed(_))
    )
}

async fn dial_hello(fixture: &Fixture, node: &Node) -> ClientSocket {
    let (mut socket, _) = connect(
        &fixture.coordinate_url(Some(&hex::encode(SESSION_NONCE))),
        Some(framing::SUBPROTOCOL),
    )
    .await
    .expect("coordinate upgrade with a valid credential and nonce");
    let hello = node.hello(&SESSION_NONCE, None, 0, false);
    send_request(
        &mut socket,
        pb::CoordRequest {
            msg: Some(pb::coord_request::Msg::Hello(hello)),
        },
    )
    .await;
    socket
}

#[derive(Default)]
struct RecordingMinter {
    seen: Mutex<Vec<RelayTokenClaims>>,
}

impl RelayTokenMinter for RecordingMinter {
    fn mint(&self, claims: &RelayTokenClaims) -> Result<pb::RelayToken, RelayTokenError> {
        self.seen.lock().expect("minter lock").push(claims.clone());
        Ok(pb::RelayToken {
            token: "signed.token.value".to_owned(),
            expires_at: claims.exp,
        })
    }
}

fn relay_token_body(node_id: Uuid) -> serde_json::Value {
    serde_json::json!({
        "node_id": node_id,
        "wg_public_key": URL_SAFE_NO_PAD.encode([5_u8; 32]),
        "ttl_seconds": 60,
    })
}

async fn envelope_json(response: reqwest::Response) -> serde_json::Value {
    let status = response.status();
    let body = response.text().await.expect("read error envelope");
    serde_json::from_str(&body)
        .unwrap_or_else(|error| panic!("envelope body {body:?} must be JSON ({status}): {error}"))
}

// ---------------------------------------------------------------------------
// Flag gating.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn mesh_surface_is_absent_when_flag_disabled() {
    let fixture = Fixture::start(false, false, MeshService::unwired()).await;

    let response = fixture
        .get("/api/v1/mesh/relaymap")
        .send()
        .await
        .expect("GET");
    assert_eq!(response.status(), http::StatusCode::NOT_FOUND);
    assert_eq!(
        envelope_json(response).await["code"],
        serde_json::json!("NOT_FOUND")
    );

    let response = fixture
        .post_json(
            "/api/v1/mesh/relay-token",
            &relay_token_body(Uuid::new_v4()),
        )
        .send()
        .await
        .expect("POST");
    assert_eq!(response.status(), http::StatusCode::NOT_FOUND);

    expect_ws_rejection(
        &fixture.coordinate_url(Some(&hex::encode(SESSION_NONCE))),
        http::StatusCode::NOT_FOUND,
        "NOT_FOUND",
    )
    .await;

    let response = fixture
        .get("/api/v1/relay/latency-check")
        .send()
        .await
        .expect("GET");
    assert_eq!(response.status(), http::StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn relay_paths_follow_the_relay_flag() {
    let enabled = Fixture::start(true, true, MeshService::unwired()).await;

    let response = enabled
        .get("/api/v1/relay/latency-check")
        .send()
        .await
        .expect("latency check");
    assert_eq!(response.status(), http::StatusCode::NO_CONTENT);
    assert!(
        response.text().await.expect("empty body").is_empty(),
        "latency check body is empty by contract"
    );

    expect_ws_rejection(
        &enabled.ws(&format!(
            "/api/v1/relay/ws?libredev_session_token={}",
            enabled.session_token
        )),
        http::StatusCode::SERVICE_UNAVAILABLE,
        "Relay data plane is not attached.",
    )
    .await;

    let disabled = Fixture::start(true, false, MeshService::unwired()).await;
    let response = disabled
        .get("/api/v1/relay/latency-check")
        .send()
        .await
        .expect("latency check");
    assert_eq!(response.status(), http::StatusCode::NOT_FOUND);
    expect_ws_rejection(
        &disabled.ws("/api/v1/relay/ws"),
        http::StatusCode::NOT_FOUND,
        "NOT_FOUND",
    )
    .await;
}

// ---------------------------------------------------------------------------
// Authentication and wiring gates.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn mesh_routes_require_authentication() {
    let fixture = Fixture::start(true, true, MeshService::unwired()).await;
    let anonymous = reqwest::Client::new();

    let response = anonymous
        .get(fixture.http("/api/v1/mesh/relaymap"))
        .send()
        .await
        .expect("GET");
    assert_eq!(response.status(), http::StatusCode::UNAUTHORIZED);
    assert_eq!(
        envelope_json(response).await["code"],
        serde_json::json!("UNAUTHENTICATED")
    );

    let response = anonymous
        .post(fixture.http("/api/v1/mesh/relay-token"))
        .json(&relay_token_body(Uuid::new_v4()))
        .send()
        .await
        .expect("POST");
    assert_eq!(response.status(), http::StatusCode::UNAUTHORIZED);

    expect_ws_rejection(
        &fixture.ws(&format!(
            "/api/v1/mesh/coordinate?session_nonce={}",
            hex::encode(SESSION_NONCE)
        )),
        http::StatusCode::UNAUTHORIZED,
        "UNAUTHENTICATED",
    )
    .await;
}

#[tokio::test]
async fn coordinate_agent_bearer_takes_the_agent_auth_path() {
    // Spec 08: an `ldv_ag_` bearer reaches the agent-token extractor,
    // which answers uniform UNAUTHENTICATED envelopes for malformed
    // credentials before any store access; the session path never sees
    // agent-shaped bearers. A session token is not an agent credential
    // and still authenticates through `AuthContext` (the unwired
    // coordinator then answers its honest 503, proving auth ran first).
    let fixture = Fixture::start(true, false, MeshService::unwired()).await;
    let url = fixture.ws(&format!(
        "/api/v1/mesh/coordinate?session_nonce={}",
        hex::encode(SESSION_NONCE)
    ));

    match connect_with_bearer(&url, "ldv_ag_notarealtoken").await {
        Err(WsError::Http(response)) => {
            assert_eq!(response.status(), http::StatusCode::UNAUTHORIZED);
            let body = response.body().clone().unwrap_or_default();
            let text = String::from_utf8_lossy(&body);
            assert!(text.contains("UNAUTHENTICATED"), "rejection body {text:?}");
        }
        Err(other) => panic!("expected HTTP 401, got {other}"),
        Ok((mut socket, _)) => {
            let _ = socket.close(None).await;
            panic!("a malformed agent bearer must not upgrade");
        }
    }

    match connect_with_bearer(&url, &fixture.session_token).await {
        Err(WsError::Http(response)) => assert_eq!(
            response.status(),
            http::StatusCode::SERVICE_UNAVAILABLE,
            "session bearer must authenticate and reach the unwired coordinator"
        ),
        Err(other) => panic!("expected HTTP 503, got {other}"),
        Ok((mut socket, _)) => {
            let _ = socket.close(None).await;
            panic!("expected the honest 503 from the unwired coordinator, got an upgrade");
        }
    }
}

#[tokio::test]
async fn enabled_unwired_mesh_answers_honest_503() {
    let fixture = Fixture::start(true, true, MeshService::unwired()).await;

    let response = fixture
        .get("/api/v1/mesh/relaymap")
        .send()
        .await
        .expect("GET");
    assert_eq!(response.status(), http::StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        envelope_json(response).await["code"],
        serde_json::json!("UNAVAILABLE")
    );

    let response = fixture
        .post_json(
            "/api/v1/mesh/relay-token",
            &relay_token_body(Uuid::new_v4()),
        )
        .send()
        .await
        .expect("POST");
    assert_eq!(response.status(), http::StatusCode::SERVICE_UNAVAILABLE);

    expect_ws_rejection(
        &fixture.coordinate_url(Some(&hex::encode(SESSION_NONCE))),
        http::StatusCode::SERVICE_UNAVAILABLE,
        "UNAVAILABLE",
    )
    .await;
}

// ---------------------------------------------------------------------------
// Relay map.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn relay_map_serves_the_derived_map_with_cache_headers() {
    let fixture = Fixture::start(
        true,
        true,
        MeshService::wired(
            Coordinator::default(),
            Arc::new(UnconfiguredRelayTokenMinter),
        ),
    )
    .await;

    let response = fixture
        .get("/api/v1/mesh/relaymap")
        .send()
        .await
        .expect("GET");
    assert_eq!(response.status(), http::StatusCode::OK);
    assert_eq!(
        response
            .headers()
            .get(CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some(RELAY_MAP_CACHE_CONTROL)
    );
    let map: serde_json::Value = response.json().await.expect("relay map json");
    let regions = map["regions"].as_array().expect("regions array");
    assert_eq!(regions.len(), 1, "relay v1 ships one embedded region");
    let region = &regions[0];
    assert_eq!(region["region_id"], serde_json::json!(7));
    assert_eq!(region["code"], serde_json::json!("lax"));
    assert_eq!(region["embedded"], serde_json::json!(true));
    assert_eq!(
        region["home_params"]["preferred_relay"],
        serde_json::json!(7)
    );
    let node = &region["nodes"][0];
    assert_eq!(node["host"], serde_json::json!("control.example"));
    assert_eq!(node["wss_path"], serde_json::json!(RELAY_WS_PATH));
    assert_eq!(node["stun_port"], serde_json::json!(3478));
    assert_eq!(node["tcp_port"], serde_json::json!(0));
}

#[tokio::test]
async fn relay_map_prefers_the_coordinator_published_map() {
    let coordinator = Coordinator::default();
    coordinator
        .set_relay_map(pb::RelayMap {
            regions: vec![pb::RelayRegion {
                region_id: 42,
                name: "pub-region".to_owned(),
                code: "pub".to_owned(),
                embedded: false,
                nodes: vec![pb::RelayNode {
                    name: "edge-1".to_owned(),
                    host: "relay.pub.example".to_owned(),
                    stun_port: 3478,
                    tcp_port: 0,
                    wss_path: RELAY_WS_PATH.to_owned(),
                    stun_only: false,
                }],
                home_params: None,
            }],
        })
        .await
        .expect("publish relay map");
    let fixture = Fixture::start(
        true,
        true,
        MeshService::wired(coordinator, Arc::new(UnconfiguredRelayTokenMinter)),
    )
    .await;

    let response = fixture
        .get("/api/v1/mesh/relaymap")
        .send()
        .await
        .expect("GET");
    assert_eq!(response.status(), http::StatusCode::OK);
    let map: serde_json::Value = response.json().await.expect("relay map json");
    let region = &map["regions"][0];
    assert_eq!(region["region_id"], serde_json::json!(42));
    assert_eq!(region["embedded"], serde_json::json!(false));
    assert_eq!(
        region["nodes"][0]["host"],
        serde_json::json!("relay.pub.example")
    );
}

#[tokio::test]
async fn relay_map_sse_streams_the_initial_map() {
    let fixture = Fixture::start(
        true,
        true,
        MeshService::wired(
            Coordinator::default(),
            Arc::new(UnconfiguredRelayTokenMinter),
        ),
    )
    .await;

    let response = fixture
        .get("/api/v1/mesh/relaymap")
        .header(http::header::ACCEPT, "text/event-stream")
        .send()
        .await
        .expect("SSE GET");
    assert_eq!(response.status(), http::StatusCode::OK);
    assert!(
        response
            .headers()
            .get(http::header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| value.starts_with("text/event-stream")),
        "SSE content type"
    );
    assert_eq!(
        response
            .headers()
            .get(CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    let mut response = response;
    let first = tokio::time::timeout(Duration::from_secs(5), response.chunk())
        .await
        .expect("SSE first event timeout")
        .expect("SSE chunk error");
    let first = first.expect("SSE stream produced a chunk");
    let text = String::from_utf8_lossy(&first);
    assert!(text.contains("event: relaymap"), "first SSE frame: {text}");
    assert!(text.contains("region_id"), "first SSE frame: {text}");
}

// ---------------------------------------------------------------------------
// Coordinate WebSocket bridge.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn coordinate_hello_completes_with_init_and_refresh() {
    let fixture = Fixture::start(
        true,
        true,
        MeshService::wired(
            Coordinator::default(),
            Arc::new(UnconfiguredRelayTokenMinter),
        ),
    )
    .await;
    let node_id = fixture.user_id;
    let node = Node::generate_for(node_id).expect("generate mesh node");

    let (mut socket, response) = connect(
        &fixture.coordinate_url(Some(&hex::encode(SESSION_NONCE))),
        Some(framing::SUBPROTOCOL),
    )
    .await
    .expect("coordinate upgrade with a valid credential and nonce");
    assert_eq!(
        response
            .headers()
            .get("sec-websocket-protocol")
            .and_then(|value| value.to_str().ok()),
        Some(framing::SUBPROTOCOL),
        "the handshake selects the libremesh.v1 subprotocol"
    );

    let hello = node.hello(&SESSION_NONCE, None, 0, false);
    send_request(
        &mut socket,
        pb::CoordRequest {
            msg: Some(pb::coord_request::Msg::Hello(hello)),
        },
    )
    .await;

    let want = node_id.to_string();
    let init = read_until(&mut socket, "Init", |frame| frame_is_init_of(frame, &want)).await;
    let pb::coord_response::Msg::Init(init) = init.msg.expect("init frame") else {
        unreachable!("read_until returned a non-Init frame");
    };
    assert_eq!(init.epoch, 1, "a fresh coordinator starts at epoch 1");
    assert!(
        !init.resumed,
        "a Hello without a resume token is not a resume"
    );

    let refresh = read_until(&mut socket, "Refreshed", is_refreshed).await;
    let pb::coord_response::Msg::Refreshed(token) = refresh.msg.expect("refresh frame") else {
        unreachable!("read_until returned a non-Refreshed frame");
    };
    assert!(!token.token.is_empty(), "a resume token is issued");
    let now = chrono::Utc::now().timestamp();
    assert!(token.expires_at > now, "the resume token is not expired");
}

#[tokio::test]
async fn coordinate_session_cannot_claim_another_users_node_id() {
    let fixture = Fixture::start(
        true,
        false,
        MeshService::wired(
            Coordinator::default(),
            Arc::new(UnconfiguredRelayTokenMinter),
        ),
    )
    .await;
    let foreign = Node::generate().expect("foreign node identity");
    let (mut socket, _) = connect(
        &fixture.coordinate_url(Some(&hex::encode(SESSION_NONCE))),
        Some(framing::SUBPROTOCOL),
    )
    .await
    .expect("coordinate upgrade");
    send_request(
        &mut socket,
        pb::CoordRequest {
            msg: Some(pb::coord_request::Msg::Hello(foreign.hello(
                &SESSION_NONCE,
                None,
                0,
                false,
            ))),
        },
    )
    .await;
    let frame = read_until(&mut socket, "principal mismatch refusal", |frame| {
        matches!(
            frame.msg.as_ref(),
            Some(pb::coord_response::Msg::Error(message))
                if message.contains("does not match authenticated principal")
        )
    })
    .await;
    assert!(matches!(frame.msg, Some(pb::coord_response::Msg::Error(_))));
}

#[tokio::test]
async fn coordinate_subscribes_see_a_snapshot_with_an_explicit_allow_policy() {
    let fixture = Fixture::start(
        true,
        true,
        MeshService::wired(
            Coordinator::with_policy(InMemoryStore::new(), AllowAllPolicy),
            Arc::new(UnconfiguredRelayTokenMinter),
        ),
    )
    .await;
    let destination_node = Node::generate().expect("generate destination");
    let destination = fixture
        .coordinator
        .as_ref()
        .expect("wired coordinator")
        .try_connect_for(destination_node.node_id())
        .expect("destination connection");
    destination
        .hello(&destination_node, None, 0, true)
        .await
        .expect("destination hello");

    // The HTTP session may only use its own authenticated user UUID.
    let source_node = Node::generate_for(fixture.user_id).expect("generate source");
    let mut socket = dial_hello(&fixture, &source_node).await;
    let want_source = source_node.node_id().to_string();
    read_until(&mut socket, "Init for source", |frame| {
        frame_is_init_of(frame, &want_source)
    })
    .await;

    send_request(
        &mut socket,
        pb::CoordRequest {
            msg: Some(pb::coord_request::Msg::Subscribe(pb::Subscribe {
                node_id: destination_node.node_id().to_string(),
            })),
        },
    )
    .await;

    let update = read_until(&mut socket, "PeerUpdate for destination", |frame| {
        matches!(
            frame.msg.as_ref(),
            Some(pb::coord_response::Msg::PeerUpdate(update))
                if update.node_id == destination_node.node_id().to_string()
        )
    })
    .await;
    let pb::coord_response::Msg::PeerUpdate(update) = update.msg.expect("peer update") else {
        unreachable!("read_until returned a non-PeerUpdate frame");
    };
    assert_eq!(update.kind, i32::from(pb::peer_update::Kind::Upsert));
    assert!(update.node.is_some());
}

#[tokio::test]
async fn coordinate_rejects_malformed_frames_then_closes() {
    let fixture = Fixture::start(
        true,
        true,
        MeshService::wired(
            Coordinator::default(),
            Arc::new(UnconfiguredRelayTokenMinter),
        ),
    )
    .await;
    let node = Node::generate_for(fixture.user_id).expect("generate mesh node");
    let mut socket = dial_hello(&fixture, &node).await;
    let want = node.node_id().to_string();
    read_until(&mut socket, "Init", |frame| frame_is_init_of(frame, &want)).await;

    // A 4-byte big-endian length header promising 8 bytes, followed by 4.
    socket
        .send(Message::Binary(vec![0, 0, 0, 8, 0, 0, 0, 4].into()))
        .await
        .expect("send malformed frame");

    let frame = read_until(&mut socket, "error response frame", |frame| {
        matches!(frame.msg.as_ref(), Some(pb::coord_response::Msg::Error(_)))
    })
    .await;
    let pb::coord_response::Msg::Error(message) = frame.msg.expect("error frame") else {
        unreachable!("read_until returned a non-error frame");
    };
    assert!(
        message.contains("malformed"),
        "the error names the malformed frame: {message}"
    );

    let next = tokio::time::timeout(Duration::from_secs(5), socket.next())
        .await
        .expect("the stream must close after a malformed frame");
    match next {
        Some(Ok(Message::Close(_))) | None => {}
        other => panic!("expected a close after the error frame, got {other:?}"),
    }
}

#[tokio::test]
async fn coordinate_requires_a_valid_session_nonce() {
    let fixture = Fixture::start(
        true,
        true,
        MeshService::wired(
            Coordinator::default(),
            Arc::new(UnconfiguredRelayTokenMinter),
        ),
    )
    .await;
    let valid = hex::encode(SESSION_NONCE);

    expect_ws_rejection(
        &fixture.coordinate_url(None),
        http::StatusCode::BAD_REQUEST,
        "session_nonce",
    )
    .await;
    expect_ws_rejection(
        &fixture.coordinate_url(Some("zz")),
        http::StatusCode::BAD_REQUEST,
        "hex",
    )
    .await;
    expect_ws_rejection(
        &fixture.coordinate_url(Some(&hex::encode([9_u8; 31]))),
        http::StatusCode::BAD_REQUEST,
        "32 bytes",
    )
    .await;
    let duplicated = fixture.ws(&format!(
        "/api/v1/mesh/coordinate?libredev_session_token={}&session_nonce={}&session_nonce={}",
        fixture.session_token, valid, valid
    ));
    expect_ws_rejection(&duplicated, http::StatusCode::BAD_REQUEST, "Duplicate").await;
}

#[tokio::test]
async fn coordinate_requires_the_libremesh_subprotocol() {
    let fixture = Fixture::start(
        true,
        true,
        MeshService::wired(
            Coordinator::default(),
            Arc::new(UnconfiguredRelayTokenMinter),
        ),
    )
    .await;
    let url = fixture.coordinate_url(Some(&hex::encode(SESSION_NONCE)));
    match connect(&url, Some("chat.v1")).await {
        Err(WsError::Http(response)) => {
            assert_eq!(response.status(), http::StatusCode::BAD_REQUEST);
            let body = response.body().clone().unwrap_or_default();
            let text = String::from_utf8_lossy(&body);
            assert!(
                text.contains(framing::SUBPROTOCOL),
                "the rejection names the required subprotocol: {text}"
            );
        }
        Err(other) => panic!("expected HTTP 400, got {other}"),
        Ok((mut socket, _)) => {
            let _ = socket.close(None).await;
            panic!("expected HTTP 400, got a WebSocket upgrade");
        }
    }
}

// ---------------------------------------------------------------------------
// Relay-token mint seam (F3).
// ---------------------------------------------------------------------------

#[tokio::test]
async fn relay_token_mints_through_the_injected_seam() {
    let minter = Arc::new(RecordingMinter::default());
    let fixture = Fixture::start(
        true,
        true,
        MeshService::wired(Coordinator::default(), minter.clone()),
    )
    .await;
    let node_id = Uuid::new_v4();

    let response = fixture
        .post_json("/api/v1/mesh/relay-token", &relay_token_body(node_id))
        .send()
        .await
        .expect("POST");
    assert_eq!(response.status(), http::StatusCode::OK);
    assert_eq!(
        response
            .headers()
            .get(CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    let body: serde_json::Value = response.json().await.expect("mint response");
    assert_eq!(body["token"], serde_json::json!("signed.token.value"));
    let now = chrono::Utc::now().timestamp();
    let expires_at = body["expires_at"].as_i64().expect("expires_at");
    assert!(
        (59..=62).contains(&(expires_at - now)),
        "the minted token lives for the requested 60 seconds, got {}",
        expires_at - now
    );

    let seen = minter.seen.lock().expect("minter lock").clone();
    let claim = seen.first().expect("one mint");
    assert_eq!(claim.iss, libredev_mesh::token::ISSUER);
    assert_eq!(claim.aud, libredev_mesh::token::AUDIENCE);
    assert_eq!(claim.sub, node_id.to_string());
    assert_eq!(claim.wg, URL_SAFE_NO_PAD.encode([5_u8; 32]));
    assert_eq!(claim.exp - claim.iat, 60, "F3 pins the TTL at 60 seconds");
    assert!(!claim.jti.is_empty(), "each mint carries a unique id");
}

#[tokio::test]
async fn relay_token_validation_failures_name_their_field() {
    let minter = Arc::new(RecordingMinter::default());
    let fixture = Fixture::start(
        true,
        true,
        MeshService::wired(Coordinator::default(), minter.clone()),
    )
    .await;
    let node_id = Uuid::new_v4();

    let cases: Vec<(serde_json::Value, &str)> = vec![
        (
            serde_json::json!({ "node_id": "not-a-uuid", "wg_public_key": URL_SAFE_NO_PAD.encode([5_u8; 32]) }),
            "node_id",
        ),
        (
            serde_json::json!({ "node_id": node_id, "wg_public_key": "not base64 !!" }),
            "wg_public_key",
        ),
        (
            serde_json::json!({ "node_id": node_id, "wg_public_key": URL_SAFE_NO_PAD.encode([5_u8; 31]) }),
            "wg_public_key",
        ),
        (
            serde_json::json!({ "node_id": node_id, "wg_public_key": URL_SAFE_NO_PAD.encode([5_u8; 32]), "ttl_seconds": 120 }),
            "ttl_seconds",
        ),
        (
            serde_json::json!({ "node_id": node_id, "wg_public_key": URL_SAFE_NO_PAD.encode([5_u8; 32]), "ttl_seconds": 0 }),
            "ttl_seconds",
        ),
    ];
    for (body, field) in cases {
        let response = fixture
            .post_json("/api/v1/mesh/relay-token", &body)
            .send()
            .await
            .expect("POST");
        assert_eq!(
            response.status(),
            http::StatusCode::BAD_REQUEST,
            "body {body} must be rejected"
        );
        let envelope = envelope_json(response).await;
        assert_eq!(envelope["code"], serde_json::json!("VALIDATION_FAILED"));
        let validations = envelope["validations"].as_array().expect("validations");
        assert!(
            validations
                .iter()
                .any(|entry| entry["field"] == serde_json::json!(field)),
            "validation must name {field}: {envelope}"
        );
    }

    // Unknown fields are rejected (deny_unknown_fields) and so is garbage.
    let response = fixture
        .post_json(
            "/api/v1/mesh/relay-token",
            &serde_json::json!({ "node_id": node_id, "wg_public_key": URL_SAFE_NO_PAD.encode([5_u8; 32]), "surprise": true }),
        )
        .send()
        .await
        .expect("POST");
    assert_eq!(response.status(), http::StatusCode::BAD_REQUEST);

    let garbage = reqwest::Client::new()
        .post(fixture.http("/api/v1/mesh/relay-token"))
        .bearer_auth(&fixture.session_token)
        .header(CONTENT_TYPE, "application/json")
        .body("{not json")
        .send()
        .await
        .expect("POST");
    assert_eq!(garbage.status(), http::StatusCode::BAD_REQUEST);
    assert_eq!(
        envelope_json(garbage).await["code"],
        serde_json::json!("VALIDATION_FAILED")
    );

    assert!(
        minter.seen.lock().expect("minter lock").is_empty(),
        "no rejected request may reach the mint seam"
    );
}

#[tokio::test]
async fn relay_token_minting_refuses_when_unconfigured() {
    let fixture = Fixture::start(
        true,
        true,
        MeshService::wired(
            Coordinator::default(),
            Arc::new(UnconfiguredRelayTokenMinter),
        ),
    )
    .await;

    let response = fixture
        .post_json(
            "/api/v1/mesh/relay-token",
            &relay_token_body(Uuid::new_v4()),
        )
        .send()
        .await
        .expect("POST");
    assert_eq!(response.status(), http::StatusCode::SERVICE_UNAVAILABLE);
    let envelope = envelope_json(response).await;
    assert_eq!(envelope["code"], serde_json::json!("UNAVAILABLE"));
    assert!(
        envelope["message"]
            .as_str()
            .is_some_and(|message| message.contains("minting is not configured")),
        "the refusal says minting is unconfigured: {envelope}"
    );
}
