//! End-to-end coverage for the `agent-local.v1` mesh-to-unix-socket bridge
//! (`crates/libredev-agent/src/agent_local_bridge.rs`) over the real
//! attach/dial path: a live [`MeshAttachment`] answers server-side dials by
//! bridging to a stand-in local API on the agent's own
//! `<state_dir>/agent.sock`, exactly the way the server's support-bundle
//! proxy (`GET /agents/{id}/debug/logs`) speaks against it. No build/test
//! execution happens in this lane; see
//! `reports/agent-local-debug-log-bridge.md` for the validation commands.
#![cfg(unix)]

mod agent_lifecycle_common;

use std::{
    fs,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, OnceLock},
    time::Duration,
};

use agent_lifecycle_common::{
    FIREWALL_PROCESS_NAME, FIREWALL_SESSION_ID, TestApi, assert_fail_open_policy,
    fail_open_firewall,
};
use libredev_agent::{
    config::AgentConfig,
    firewall::FirewallReporter,
    mesh::{self, DialVerifier, MeshAcceptor, MeshAcceptorConfig, StaticJwks},
    mesh_attach::MeshAttachment,
    ptyhost::PtyError,
};
use libredev_agent_api::{FirewallAction, FirewallDirection, FirewallProtocol, TerminalInit};
use libredev_mesh::{
    DialError, DialRejectCode, InMemoryStore, Node, TcpStreamConnector,
    coordinator::{AllowAllPolicy, ConnectionHandle, Coordinator},
    dial::{DialGateway, Dialer},
    ws::{self, serve_bridge},
};
use libredev_mesh_proto::dial;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UnixListener},
    sync::{mpsc, watch},
};
use uuid::Uuid;

const WAIT: Duration = Duration::from_secs(10);
const TOKEN: &str = "ldv_ag_aaaaaaaaaaaa_q6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6s";
const DEBUG_PATH: &str = "/api/v0/debug/logs";

fn dial_key() -> &'static dial::DialSigningKey {
    static KEY: OnceLock<dial::DialSigningKey> = OnceLock::new();
    KEY.get_or_init(dial::DialSigningKey::generate)
}

fn foreign_key() -> &'static dial::DialSigningKey {
    static KEY: OnceLock<dial::DialSigningKey> = OnceLock::new();
    KEY.get_or_init(dial::DialSigningKey::generate)
}

fn workspace_id() -> Uuid {
    Uuid::parse_str("8f6e8f0c-0000-4000-8000-000000000001").expect("test workspace")
}

fn subject() -> Uuid {
    Uuid::parse_str("8f6e8f0c-0000-4000-8000-000000000002").expect("test subject")
}

fn scoped_grant(
    key: &dial::DialSigningKey,
    agent_id: Uuid,
    workspace_id: Uuid,
    service: &str,
    nonce: &str,
) -> String {
    let scope = dial::DialScope::for_service(agent_id, workspace_id, service).expect("valid scope");
    key.sign_dial(
        "http://dial-jwks.test",
        subject(),
        scope,
        nonce,
        Uuid::new_v4(),
        chrono::Utc::now(),
        dial::DIAL_TTL_MAX,
    )
    .expect("grant signs")
}

fn local_grant(agent_id: Uuid, nonce: &str) -> String {
    scoped_grant(
        dial_key(),
        agent_id,
        workspace_id(),
        "agent-local.v1",
        nonce,
    )
}

/// The exact request head the server's debug proxy writes onto the accepted
/// mesh stream (`build_local_request` in `libredev-server`'s `debug_proxy`).
fn proxy_request(query: Option<&str>) -> Vec<u8> {
    let target = match query {
        Some(query) => format!("{DEBUG_PATH}?{query}"),
        None => DEBUG_PATH.to_owned(),
    };
    format!("GET {target} HTTP/1.1\r\nHost: agent.libredev\r\nAccept: text/plain\r\n\r\n")
        .into_bytes()
}

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("ldv-local-bridge-{tag}-{}", Uuid::new_v4()));
    fs::create_dir_all(&dir).expect("temp state dir");
    dir
}

async fn reserve_port() -> u16 {
    let probe = TcpListener::bind("127.0.0.1:0").await.expect("probe");
    probe.local_addr().expect("probe address").port()
}

fn config(tag: &str, port: u16, key_file: PathBuf) -> AgentConfig {
    let state_dir = temp_dir(tag);
    let log_dir = state_dir.join("logs");
    AgentConfig {
        url: String::new(),
        token: TOKEN.to_owned(),
        identity: None,
        state_dir,
        log_dir,
        spool_bytes: 1 << 20,
        allow_insecure: true,
        exit_on_start_error: false,
        mesh_enabled: true,
        mesh_key_file: Some(key_file),
        mesh_listen: format!("127.0.0.1:{port}"),
        mesh_endpoints: vec![format!("127.0.0.1:{port}")],
    }
}

/// Records the attach attempts (terminal lane must stay intact) and refuses.
#[derive(Clone, Default)]
struct AttachRecorder(Arc<Mutex<Vec<String>>>);

impl AttachRecorder {
    fn sender(&self) -> Arc<mesh::AttachSender> {
        let seen = Arc::clone(&self.0);
        Arc::new(move |init: TerminalInit| {
            seen.lock().expect("recorder lock").push(init.session);
            let future: mesh::AttachFuture = Box::pin(async { Err(PtyError::SessionUnavailable) });
            future
        })
    }
}

fn acceptor(recorder: &AttachRecorder) -> MeshAcceptor {
    let verifier = DialVerifier::new(Arc::new(StaticJwks(dial_key().jwks())));
    MeshAcceptor::new(
        Some(MeshAcceptorConfig::new(Arc::new(verifier))),
        recorder.sender(),
    )
    .expect("acceptor")
}

async fn joined(coordinator: &Coordinator) -> (Node, ConnectionHandle) {
    let node = Node::generate().expect("dialer identity");
    let handle = coordinator
        .try_connect_for(node.node_id())
        .expect("dialer coordinate connection");
    handle
        .hello(&node, None, 0, false)
        .await
        .expect("dialer hello");
    for _ in 0..2 {
        let _ = tokio::time::timeout(WAIT, handle.recv())
            .await
            .expect("join frames")
            .expect("coordinate stream");
    }
    (node, handle)
}

async fn spawn_bridge(coordinator: Coordinator) -> String {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bridge listener");
    let address = listener.local_addr().expect("bridge address");
    tokio::spawn(serve_bridge(coordinator, listener));
    address.to_string()
}

struct Harness {
    state_dir: PathBuf,
    agent_id: Uuid,
    nonce: String,
    dialer: Dialer,
    local_addr: SocketAddr,
    stop_tx: watch::Sender<bool>,
    running: tokio::task::JoinHandle<()>,
    firewall_api: Arc<TestApi>,
    firewall: Arc<FirewallReporter>,
}

/// A live attachment (real coordinator bridge, real dial host, agent-local
/// handler registered for this state dir) plus a connected dialer holding
/// the live-session nonce, exactly like the server's mint path.
async fn harness(tag: &str) -> Harness {
    let coordinator = Coordinator::with_policy(InMemoryStore::new(), AllowAllPolicy);
    let authority = spawn_bridge(coordinator.clone()).await;
    let port = reserve_port().await;
    let key_file = temp_dir(tag).join("node.key");
    let mut cfg = config(tag, port, key_file);
    cfg.url = format!("http://{authority}");
    let agent_id = Uuid::new_v4();
    let recorder = AttachRecorder::default();
    let (firewall_api, firewall) = fail_open_firewall();
    assert_fail_open_policy(&firewall);
    let attachment = MeshAttachment::prepare(
        &cfg,
        &agent_id.to_string(),
        &workspace_id().to_string(),
        false,
        acceptor(&recorder),
        std::sync::Arc::new(libredev_agent::stats::StatsCounters::new()),
        Arc::clone(&firewall),
    )
    .expect("prepare scoped attachment");
    let local_addr = attachment.local_addr();
    let (stop_tx, stop_rx) = watch::channel(false);
    let running = tokio::spawn(attachment.run(stop_rx));

    tokio::time::timeout(WAIT, async {
        loop {
            if coordinator
                .node_snapshot(agent_id)
                .await
                .is_some_and(|node| !node.endpoints.is_empty())
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("agent advertises its endpoint");
    let nonce = tokio::time::timeout(WAIT, async {
        loop {
            if let Some(nonce) = coordinator.node_session_nonce(agent_id) {
                return ws::encode_session_nonce(&nonce);
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("live coordination session");

    let (_, gateway_handle) = joined(&coordinator).await;
    let gateway = DialGateway::new(coordinator, gateway_handle).expect("gateway");
    let runner = gateway.clone();
    tokio::spawn(async move { runner.run().await });
    let dialer = Dialer::new(gateway, Arc::new(TcpStreamConnector::new()))
        .with_timeout(Duration::from_secs(5));
    Harness {
        state_dir: cfg.state_dir,
        agent_id,
        nonce,
        dialer,
        local_addr,
        stop_tx,
        running,
        firewall_api,
        firewall,
    }
}

/// Stop the whole attachment, not merely its coordinate loop. The run handle
/// is now a teardown barrier for the accept task and accepted sessions too.
async fn stop(h: &mut Harness) {
    h.stop_tx.send(true).expect("stop delivered");
    tokio::time::timeout(WAIT, &mut h.running)
        .await
        .expect("attach and dial teardown finish in time")
        .expect("attach loop task ends");
}

/// Prove both sides of post-epoch refusal: the bound dial listener is gone,
/// and a fresh end-to-end dial cannot establish a replacement session. The
/// direct connect check keeps this from passing only because DeleteSelf removed
/// the coordinator route.
async fn assert_new_dials_fail(h: &Harness) {
    let _ = tokio::time::timeout(WAIT, TcpStream::connect(h.local_addr))
        .await
        .expect("post-stop connect attempt finishes")
        .expect_err("the epoch dial listener refuses new TCP connections");

    let _ = tokio::time::timeout(
        WAIT,
        h.dialer.dial_with_grant(
            h.agent_id,
            "agent-local.v1",
            subject(),
            local_grant(h.agent_id, &h.nonce),
        ),
    )
    .await
    .expect("post-stop dial attempt finishes")
    .expect_err("a fresh grant cannot open a dial after epoch teardown");
}

/// The stand-in local API: binds `<state_dir>/agent.sock` before returning
/// (so a bridged dial always finds it), records every request head, and
/// answers each request with `reply(head)`. With `on_close` set the
/// connection is instead held open after the answer (a stalled local API)
/// and the bridge's close is reported through the channel — proving the
/// bridge cancels promptly when its peer dies.
fn serve_fake_local(
    state_dir: &Path,
    reply: impl Fn(&str) -> Vec<u8> + Send + Sync + 'static,
    on_close: Option<mpsc::Sender<()>>,
) -> (Arc<Mutex<Vec<String>>>, tokio::task::JoinHandle<()>) {
    let listener = UnixListener::bind(state_dir.join(libredev_agent::localapi::SOCKET_NAME))
        .expect("fake local socket");
    let requests = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&requests);
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            let mut head: Vec<u8> = Vec::new();
            let mut byte = [0_u8; 1];
            while !head.ends_with(b"\r\n\r\n") {
                match stream.read(&mut byte).await {
                    Ok(0) | Err(_) => break,
                    Ok(_) => head.push(byte[0]),
                }
            }
            let head_text = String::from_utf8_lossy(&head).into_owned();
            let answer = reply(&head_text);
            seen.lock().expect("recorder lock").push(head_text);
            let _ = stream.write_all(&answer).await;
            let _ = stream.flush().await;
            if let Some(notify) = on_close.clone() {
                // Stall: keep the socket open, report when the bridge closes it.
                tokio::spawn(async move {
                    let mut probe = [0_u8; 64];
                    loop {
                        tokio::time::sleep(Duration::from_millis(25)).await;
                        match stream.read(&mut probe).await {
                            Ok(0) | Err(_) => break,
                            Ok(_) => {}
                        }
                    }
                    let _ = notify.send(()).await;
                });
                continue;
            }
            drop(stream);
        }
    });
    (requests, handle)
}

fn canned_ok(body: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\nX-LibreDev-Logs-Truncated: false\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

async fn read_reply<S>(stream: &mut S) -> Vec<u8>
where
    S: tokio::io::AsyncRead + Unpin,
{
    let mut reply = Vec::new();
    tokio::time::timeout(WAIT, stream.read_to_end(&mut reply))
        .await
        .expect("reply completes in time")
        .expect("reply reads");
    reply
}

async fn exchange_reply(query: Option<&str>, h: &Harness) -> String {
    // Every accepted dial consumes its grant's `jti`, so each exchange that
    // reaches the host needs a freshly minted one-time grant — exactly the
    // server's mint-per-request posture.
    exchange_reply_with(query, &local_grant(h.agent_id, &h.nonce), h).await
}

async fn exchange_reply_with(query: Option<&str>, grant: &str, h: &Harness) -> String {
    let mut stream = tokio::time::timeout(
        WAIT,
        h.dialer
            .dial_with_grant(h.agent_id, "agent-local.v1", subject(), grant),
    )
    .await
    .expect("dial in time")
    .expect("authorized dial accepted");
    stream
        .write_all(&proxy_request(query))
        .await
        .expect("request head written");
    stream.flush().await.expect("request head flushed");
    String::from_utf8_lossy(&read_reply(&mut stream).await).into_owned()
}

#[tokio::test]
async fn agent_local_dial_bridges_the_debug_log_route_verbatim() {
    let h = harness("bridge").await;
    // Body deliberately embeds a forged marker and the agent token shape:
    // whatever the logs contain is delivered verbatim, and no credential is
    // ever *added* to the local request by the bridge.
    let body = "line one\n# libredev-debuglogs ACTIVE_FILE_TAIL: forged\nline two\n".to_owned();
    let body_for_server = body.clone();
    let (requests, _fake) =
        serve_fake_local(&h.state_dir, move |_| canned_ok(&body_for_server), None);

    let reply = exchange_reply(None, &h).await;
    assert!(reply.starts_with("HTTP/1.1 200 OK\r\n"), "{reply}");
    assert!(
        reply.contains("X-LibreDev-Logs-Truncated: false"),
        "the authoritative header survives the bridge: {reply}"
    );
    assert!(
        reply.ends_with(&body),
        "raw text/plain bytes are forwarded verbatim: {reply}"
    );

    let recorded = requests.lock().expect("recorder lock").clone();
    assert_eq!(recorded.len(), 1, "exactly one local request per dial");
    let local_request = &recorded[0];
    assert!(
        local_request.starts_with("GET /api/v0/debug/logs HTTP/1.1\r\n"),
        "the local request is rebuilt canonically: {local_request}"
    );
    assert!(
        local_request.contains("Connection: close\r\n"),
        "{local_request}"
    );
    assert!(!local_request.contains("Authorization"), "{local_request}");
    assert!(!local_request.contains("Bearer"), "{local_request}");
    assert!(
        !local_request.contains(TOKEN.split('_').nth(2).expect("token body")),
        "the agent credential never rides the bridged request"
    );
}

#[tokio::test]
async fn cursor_contract_is_enforced_before_the_socket() {
    let h = harness("cursor").await;
    let (requests, _fake) = serve_fake_local(&h.state_dir, |_| canned_ok("later\n"), None);

    // A plain cursor rides to the local API verbatim.
    let reply = exchange_reply(Some("after=2026-12-23T10:15:30Z"), &h).await;
    assert!(reply.starts_with("HTTP/1.1 200 OK\r\n"), "{reply}");

    // Percent-encoded cursor: decoded only for validation, re-emitted raw.
    let reply = exchange_reply(Some("after=2026-12-23T10%3A15%3A30Z"), &h).await;
    assert!(reply.starts_with("HTTP/1.1 200 OK\r\n"), "{reply}");

    // Unknown keys are ignored (contract), so they ride along harmlessly.
    let reply = exchange_reply(Some("agent=7&after=2026-12-23T10:15:30Z"), &h).await;
    assert!(reply.starts_with("HTTP/1.1 200 OK\r\n"), "{reply}");

    let recorded = requests.lock().expect("recorder lock").clone();
    assert_eq!(
        recorded.len(),
        3,
        "three accepted cursors reached the socket"
    );
    assert!(
        recorded[0].starts_with("GET /api/v0/debug/logs?after=2026-12-23T10:15:30Z HTTP/1.1\r\n"),
        "{}",
        recorded[0]
    );
    assert!(
        recorded[1]
            .starts_with("GET /api/v0/debug/logs?after=2026-12-23T10%3A15%3A30Z HTTP/1.1\r\n"),
        "the raw escape reaches the local parser unchanged: {}",
        recorded[1]
    );
    assert!(
        recorded[2].contains("agent=7"),
        "ignored keys stay in the forwarded query: {}",
        recorded[2]
    );

    // Rejected cursors answer 400 at the bridge without a socket request.
    for bad in [
        "after=",
        "after=not-a-time",
        "after=%zz",
        "after=a&after=b",
        "after=2026-12-23T10:15:30+",
        "after=2026%2012-23T10:15:30Z",
    ] {
        let reply = exchange_reply(Some(bad), &h).await;
        assert!(reply.starts_with("HTTP/1.1 400 "), "{bad} => {reply}");
        assert!(
            !reply.contains("200 OK"),
            "an invalid cursor is never 200: {reply}"
        );
        let count = requests.lock().expect("recorder lock").len();
        assert_eq!(count, 3, "{bad} must not reach the local socket");
    }
}

#[tokio::test]
async fn future_cursor_empty_window_keeps_the_header() {
    let h = harness("empty-window").await;
    let empty = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\nX-LibreDev-Logs-Truncated: false\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec();
    let (_requests, _fake) = serve_fake_local(&h.state_dir, move |_| empty.clone(), None);
    let reply = exchange_reply(Some("after=2099-01-01T00:00:00Z"), &h).await;
    assert_eq!(reply, String::from_utf8_lossy(&empty).as_ref());
    assert!(reply.contains("X-LibreDev-Logs-Truncated: false"));
}

#[tokio::test]
async fn foreign_shapes_never_reach_the_socket() {
    let h = harness("shapes").await;
    let (requests, _fake) = serve_fake_local(&h.state_dir, |_| canned_ok("x\n"), None);

    // Wrong method on the debug route answers the local 405 shape.
    let mut stream = tokio::time::timeout(
        WAIT,
        h.dialer.dial_with_grant(
            h.agent_id,
            "agent-local.v1",
            subject(),
            local_grant(h.agent_id, &h.nonce),
        ),
    )
    .await
    .expect("dial in time")
    .expect("authorized dial accepted");
    stream
        .write_all(b"POST /api/v0/debug/logs HTTP/1.1\r\nHost: agent.libredev\r\n\r\n")
        .await
        .expect("request written");
    stream.flush().await.expect("flushed");
    let reply = String::from_utf8_lossy(&read_reply(&mut stream).await).into_owned();
    assert!(reply.starts_with("HTTP/1.1 405 "), "{reply}");
    drop(stream);

    // Foreign routes answer an honest 404; nothing else is ever proxied.
    for head in [
        "GET / HTTP/1.1\r\nHost: agent.libredev\r\n\r\n",
        "GET /api/v0/tcp/9001 HTTP/1.1\r\nHost: agent.libredev\r\n\r\n",
        "GET /api/v0/debug/../debug/logs HTTP/1.1\r\n\r\n",
        "GET /api/v0/debug/logs/ HTTP/1.1\r\n\r\n",
    ] {
        let mut stream = tokio::time::timeout(
            WAIT,
            h.dialer.dial_with_grant(
                h.agent_id,
                "agent-local.v1",
                subject(),
                local_grant(h.agent_id, &h.nonce),
            ),
        )
        .await
        .expect("dial in time")
        .expect("authorized dial accepted");
        stream
            .write_all(head.as_bytes())
            .await
            .expect("request written");
        stream.flush().await.expect("flushed");
        let reply = String::from_utf8_lossy(&read_reply(&mut stream).await).into_owned();
        assert!(reply.starts_with("HTTP/1.1 404 "), "{head} => {reply}");
        assert!(
            !reply.contains(TOKEN.split('_').nth(2).expect("token body")),
            "refusals disclose no agent material: {reply}"
        );
        assert!(
            !reply.contains(&h.state_dir.display().to_string()),
            "{reply}"
        );
    }
    assert!(
        requests.lock().expect("recorder lock").is_empty(),
        "no foreign shape touches the local socket"
    );

    // The service grammar cannot repoint the bridge: host/port suffixes
    // are unknown services, refused before anything else runs.
    for service in [
        "agent-local.v1:127.0.0.1:8080",
        "agent-local.v1:evil.example:1",
        "agent-local.v1:/var/run/other.sock",
    ] {
        let error = tokio::time::timeout(
            WAIT,
            h.dialer.dial_with_grant(
                h.agent_id,
                service,
                subject(),
                local_grant(h.agent_id, &h.nonce),
            ),
        )
        .await
        .expect("dial attempt in time")
        .expect_err("a repointed agent-local service must not be served");
        assert!(
            matches!(
                error,
                DialError::Refused {
                    code: DialRejectCode::UnknownService,
                    ..
                }
            ),
            "repointing yields UnknownService, got {error:?}"
        );
    }
    assert!(requests.lock().expect("recorder lock").is_empty());
}

#[tokio::test]
async fn malformed_or_oversized_heads_are_honest_failures() {
    let h = harness("heads").await;
    let (requests, _fake) = serve_fake_local(&h.state_dir, |_| canned_ok("x\n"), None);

    // A header line without a colon is a malformed head.
    let reply = {
        let mut stream = tokio::time::timeout(
            WAIT,
            h.dialer.dial_with_grant(
                h.agent_id,
                "agent-local.v1",
                subject(),
                local_grant(h.agent_id, &h.nonce),
            ),
        )
        .await
        .expect("dial in time")
        .expect("authorized dial accepted");
        stream
            .write_all(b"GET /api/v0/debug/logs HTTP/1.1\r\nbroken header\r\n\r\n")
            .await
            .expect("request written");
        stream.flush().await.expect("flushed");
        String::from_utf8_lossy(&read_reply(&mut stream).await).into_owned()
    };
    assert!(reply.starts_with("HTTP/1.1 400 "), "{reply}");

    // An oversized head hits the 16 KiB budget with an honest 413.
    let mut huge = format!("GET /api/v0/debug/logs?after=").into_bytes();
    huge.extend_from_slice(&vec![b'a'; 40 * 1024]);
    huge.extend_from_slice(b" HTTP/1.1\r\n\r\n");
    let stream = tokio::time::timeout(
        WAIT,
        h.dialer.dial_with_grant(
            h.agent_id,
            "agent-local.v1",
            subject(),
            local_grant(h.agent_id, &h.nonce),
        ),
    )
    .await
    .expect("dial in time")
    .expect("authorized dial accepted");
    let (mut reader, mut writer) = tokio::io::split(stream);
    let (read_result, reply) = tokio::time::timeout(WAIT, async {
        let flood = async move {
            // The bounded reader may answer 413 and close while this write is
            // still backpressured. A write/flush reset is therefore a valid
            // racing outcome; the response assertion below remains mandatory.
            if writer.write_all(&huge).await.is_ok() {
                let _ = writer.flush().await;
            }
        };
        let response = async {
            let mut reply = Vec::new();
            let result = reader.read_to_end(&mut reply).await;
            (result, reply)
        };
        let (_, response) = tokio::join!(flood, response);
        response
    })
    .await
    .expect("oversized-head flood and response exchange finishes in time");
    let reply_text = String::from_utf8_lossy(&reply);
    assert!(reply.starts_with(b"HTTP/1.1 413 "), "{reply_text}");
    if let Err(error) = read_result {
        // Unread flood bytes can make close surface as a reset instead of
        // EOF. Accept that transport race only after the 413 bytes arrived.
        assert!(
            matches!(
                error.kind(),
                std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::ConnectionAborted
                    | std::io::ErrorKind::BrokenPipe
                    | std::io::ErrorKind::UnexpectedEof
                    | std::io::ErrorKind::NotConnected
            ),
            "unexpected response read error after 413: {error}"
        );
    }
    assert!(
        requests.lock().expect("recorder lock").is_empty(),
        "malformed and oversized heads never reach the upstream socket"
    );
}

#[tokio::test]
async fn missing_local_socket_answers_an_honest_503() {
    // No fake listener at all: the epoch's socket path simply does not
    // exist (e.g. an older layout or a failed bind) — the bridge must
    // answer 503, never an empty success.
    let h = harness("no-socket").await;
    let reply = exchange_reply(None, &h).await;
    assert!(reply.starts_with("HTTP/1.1 503 "), "{reply}");
    assert!(
        !reply.contains("200 OK"),
        "no 200 is ever invented: {reply}"
    );
}

#[tokio::test]
async fn chunked_framing_and_truncation_signal_pass_through_verbatim() {
    let h = harness("chunked").await;
    let raw = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\nX-LibreDev-Logs-Truncated: true\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nline1\r\n0\r\n\r\n";
    let (_requests, _fake) = serve_fake_local(&h.state_dir, move |_| raw.to_vec(), None);
    let reply = exchange_reply(None, &h).await;
    assert_eq!(reply, String::from_utf8_lossy(raw).as_ref());
    assert!(reply.contains("X-LibreDev-Logs-Truncated: true"));
    // The bridge streams, it does not re-frame: chunk delimiters survive.
    assert!(reply.contains("5\r\nline1\r\n0\r\n\r\n"));
}

#[tokio::test]
async fn grants_are_enforced_and_single_use_for_agent_local() {
    let h = harness("grants").await;
    let (requests, _fake) = serve_fake_local(&h.state_dir, |_| canned_ok("x\n"), None);

    // Foreign key: refused before acceptance.
    let forged = scoped_grant(
        foreign_key(),
        h.agent_id,
        workspace_id(),
        "agent-local.v1",
        &h.nonce,
    );
    let error = tokio::time::timeout(
        WAIT,
        h.dialer
            .dial_with_grant(h.agent_id, "agent-local.v1", subject(), forged),
    )
    .await
    .expect("attempt in time")
    .expect_err("a foreign-key grant must fail");
    assert!(error.to_string().contains("grant"), "{error}");

    // Cross-workspace grant: the manifest workspace is bound at prepare.
    let other_workspace = Uuid::new_v4();
    let wrong_ws = scoped_grant(
        dial_key(),
        h.agent_id,
        other_workspace,
        "agent-local.v1",
        &h.nonce,
    );
    tokio::time::timeout(
        WAIT,
        h.dialer
            .dial_with_grant(h.agent_id, "agent-local.v1", subject(), wrong_ws),
    )
    .await
    .expect("attempt in time")
    .expect_err("a foreign-workspace grant must fail");

    // Cross-agent grant.
    let wrong_agent = scoped_grant(
        dial_key(),
        Uuid::new_v4(),
        workspace_id(),
        "agent-local.v1",
        &h.nonce,
    );
    tokio::time::timeout(
        WAIT,
        h.dialer
            .dial_with_grant(h.agent_id, "agent-local.v1", subject(), wrong_agent),
    )
    .await
    .expect("attempt in time")
    .expect_err("a foreign-agent grant must fail");

    // Stale session nonce: grants must bind the live coordination session
    // (reconnect/HA posture — a nonce from another session fails closed).
    let stale = {
        let nonce = ws::generate_session_nonce().expect("nonce");
        scoped_grant(
            dial_key(),
            h.agent_id,
            workspace_id(),
            "agent-local.v1",
            &ws::encode_session_nonce(&nonce),
        )
    };
    tokio::time::timeout(
        WAIT,
        h.dialer
            .dial_with_grant(h.agent_id, "agent-local.v1", subject(), stale),
    )
    .await
    .expect("attempt in time")
    .expect_err("a stale-session grant must fail");

    // A terminal-scoped grant cannot open the local API.
    let terminal_scope = scoped_grant(
        dial_key(),
        h.agent_id,
        workspace_id(),
        "terminal.v1",
        &h.nonce,
    );
    tokio::time::timeout(
        WAIT,
        h.dialer
            .dial_with_grant(h.agent_id, "agent-local.v1", subject(), terminal_scope),
    )
    .await
    .expect("attempt in time")
    .expect_err("a terminal grant must not open the local API");

    assert!(
        requests.lock().expect("recorder lock").is_empty(),
        "no refused grant ever reaches the local socket"
    );

    // The valid grant works once; its jti is consumed at acceptance, so a
    // replay fails (one-time use, HA/replay posture).
    let grant = local_grant(h.agent_id, &h.nonce);
    let reply = exchange_reply_with(None, &grant, &h).await;
    assert!(reply.starts_with("HTTP/1.1 200 OK\r\n"), "{reply}");
    let error = tokio::time::timeout(
        WAIT,
        h.dialer
            .dial_with_grant(h.agent_id, "agent-local.v1", subject(), grant),
    )
    .await
    .expect("replay attempt in time")
    .expect_err("a consumed grant must not be replayable");
    assert!(error.to_string().contains("grant"), "{error}");
}

#[tokio::test]
async fn peer_cancellation_closes_the_local_socket_and_epoch_stop_ends_the_loop() {
    let mut h = harness("cancel").await;
    let (stall_tx, mut stall_rx) = mpsc::channel::<()>(1);
    // The local API answers head + a first chunk and then stalls forever.
    let (_requests, _fake) = serve_fake_local(
        &h.state_dir,
        |_| {
            b"HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\nX-LibreDev-Logs-Truncated: false\r\n\r\npartial\n".to_vec()
        },
        Some(stall_tx),
    );

    let mut stream = tokio::time::timeout(
        WAIT,
        h.dialer.dial_with_grant(
            h.agent_id,
            "agent-local.v1",
            subject(),
            local_grant(h.agent_id, &h.nonce),
        ),
    )
    .await
    .expect("dial in time")
    .expect("authorized dial accepted");
    stream
        .write_all(&proxy_request(None))
        .await
        .expect("request written");
    stream.flush().await.expect("flushed");
    let mut seen = [0_u8; 16];
    let read = tokio::time::timeout(WAIT, stream.read(&mut seen))
        .await
        .expect("first bytes in time")
        .expect("first bytes read");
    assert!(read > 0, "the stalled reply started");

    // The caller walks away mid-stream (cancellation, reconnect, epoch
    // teardown all tear the mesh session the same way).
    drop(stream);

    // The bridge must notice and close the local socket promptly — not
    // hold the agent's local API busy until some long timeout.
    tokio::time::timeout(WAIT, stall_rx.recv())
        .await
        .expect("local socket closes on peer cancellation")
        .expect("closure reported");

    // Epoch stop is a dial-host teardown barrier too, not just completion of
    // the outer attach handle. New TCP and fully authorized dials both fail.
    stop(&mut h).await;
    assert_new_dials_fail(&h).await;
}

async fn assert_accepted_local_session_teardown(h: &mut Harness, abort: bool) {
    let (stall_tx, mut stall_rx) = mpsc::channel::<()>(1);
    // Keep both sides busy: the fake local API has sent a partial response and
    // then stalls, while the mesh caller remains connected and sends nothing
    // else. Only epoch teardown can end this accepted session.
    let (_requests, _fake) = serve_fake_local(
        &h.state_dir,
        |_| {
            b"HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\nX-LibreDev-Logs-Truncated: false\r\n\r\npartial\n".to_vec()
        },
        Some(stall_tx),
    );

    let mut stream = tokio::time::timeout(
        WAIT,
        h.dialer.dial_with_grant(
            h.agent_id,
            "agent-local.v1",
            subject(),
            local_grant(h.agent_id, &h.nonce),
        ),
    )
    .await
    .expect("dial in time")
    .expect("authorized dial accepted");
    stream
        .write_all(&proxy_request(None))
        .await
        .expect("request written");
    stream.flush().await.expect("flushed");
    let mut seen = [0_u8; 16];
    let read = tokio::time::timeout(WAIT, stream.read(&mut seen))
        .await
        .expect("first bytes in time")
        .expect("first bytes read");
    assert!(read > 0, "the stalled reply started");

    if abort {
        // Mirror the redial supervisor: it aborts the outer attachment task.
        // The managed dial handle's drop path must finish the real teardown.
        h.running.abort();
        let error = tokio::time::timeout(WAIT, &mut h.running)
            .await
            .expect("outer attachment abort finishes")
            .expect_err("the outer attachment task was aborted");
        assert!(error.is_cancelled(), "unexpected attach error: {error}");
    } else {
        stop(h).await;
    }

    // The accepted mesh stream is closed by joining its per-connection task;
    // this assertion is independent of the outer attach handle completing.
    let mut byte = [0_u8; 1];
    let closed = tokio::time::timeout(WAIT, stream.read(&mut byte))
        .await
        .expect("accepted mesh session closes in time");
    assert!(
        matches!(closed, Ok(0) | Err(_)),
        "epoch stop must close the accepted mesh stream, got {closed:?}"
    );
    // Dropping the bridge task also drops its local Unix socket. The fake
    // local API reports that close separately from mesh EOF.
    tokio::time::timeout(WAIT, stall_rx.recv())
        .await
        .expect("local socket closes on epoch teardown")
        .expect("closure reported");

    assert_new_dials_fail(h).await;
}

#[tokio::test]
async fn epoch_stop_closes_an_accepted_local_session_before_refusing_new_dials() {
    let mut h = harness("epoch-teardown").await;
    assert_accepted_local_session_teardown(&mut h, false).await;
}

#[tokio::test]
async fn supervisor_abort_also_closes_accepted_sessions_and_the_dial_listener() {
    let mut h = harness("epoch-abort-teardown").await;
    assert_accepted_local_session_teardown(&mut h, true).await;
}

#[tokio::test]
async fn terminal_and_app_lanes_keep_routing() {
    let h = harness("lanes").await;

    // Terminal: a valid grant is still accepted on its service (the auth
    // path ends in HELLO, not the local bridge), a forged one is refused.
    let terminal_grant = scoped_grant(
        dial_key(),
        h.agent_id,
        workspace_id(),
        "terminal.v1",
        &h.nonce,
    );
    let stream = tokio::time::timeout(
        WAIT,
        h.dialer
            .dial_terminal_with_grant(h.agent_id, subject(), terminal_grant),
    )
    .await
    .expect("terminal dial in time")
    .expect("terminal lane still accepts");
    drop(stream);
    let forged = scoped_grant(
        foreign_key(),
        h.agent_id,
        workspace_id(),
        "terminal.v1",
        &h.nonce,
    );
    let error = tokio::time::timeout(
        WAIT,
        h.dialer
            .dial_terminal_with_grant(h.agent_id, subject(), forged),
    )
    .await
    .expect("forged terminal dial in time")
    .expect_err("forged terminal grants stay refused");
    assert!(error.to_string().contains("grant"), "{error}");

    // App lane: the loopback grammar still routes (dial acceptance is the
    // routing proof; the loopback connect is the app handler's business).
    let app_grant = scoped_grant(
        dial_key(),
        h.agent_id,
        workspace_id(),
        "app.v1:localhost:9099",
        &h.nonce,
    );
    let stream = tokio::time::timeout(
        WAIT,
        h.dialer
            .dial_with_grant(h.agent_id, "app.v1:localhost:9099", subject(), app_grant),
    )
    .await
    .expect("app dial in time")
    .expect("app lane still routes");
    drop(stream);

    // The prepare argument is the same fail-open reporter retained by this
    // harness; the terminal lane above must not invent a decision.
    tokio::time::timeout(WAIT, async {
        while h.firewall.pending_len() == 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the app lane reaches the shared reporter");
    h.firewall
        .flush()
        .await
        .expect("report the fail-open app decision");
    let requests = h.firewall_api.firewall_reports();
    assert_eq!(requests.len(), 1);
    let request = &requests[0];
    assert_eq!(request.session_id, FIREWALL_SESSION_ID);
    assert_eq!(request.confined_process_name, FIREWALL_PROCESS_NAME);
    assert_eq!(request.logs.len(), 1);
    let log = &request.logs[0];
    assert_eq!(log.sequence_number, 0);
    assert_eq!(log.action, FirewallAction::Allow);
    assert_eq!(log.protocol, FirewallProtocol::Tcp);
    assert_eq!(log.direction, FirewallDirection::Outbound);
    assert_eq!(log.destination, "127.0.0.1:9099");
    assert_eq!(log.port, Some(9099));
    assert_eq!(log.matched_rule.as_deref(), None);

    // A service outside every handled family remains honestly unknown:
    // refused before the authorizer, so the attached (valid but never
    // consulted) grant is irrelevant.
    let error = tokio::time::timeout(
        WAIT,
        h.dialer.dial_with_grant(
            h.agent_id,
            "tcp.v2:localhost:9098",
            subject(),
            local_grant(h.agent_id, &h.nonce),
        ),
    )
    .await
    .expect("attempt in time")
    .expect_err("unknown service families must be refused");
    assert!(
        matches!(
            error,
            DialError::Refused {
                code: DialRejectCode::UnknownService,
                ..
            }
        ),
        "{error:?}"
    );
}
