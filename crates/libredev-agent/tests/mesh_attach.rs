//! Mesh attach loop over loopback: a real [`MeshAttachment`] (bound dial
//! listener, agent_id-bound node key, coordination WebSocket client) joins a
//! live [`Coordinator`] through the embedded bridge, acknowledges a tunnel
//! request, and answers a gateway terminal dial all the way into the
//! [`libredev_agent::mesh`] acceptance path. No root, no host `tun` device.

mod agent_lifecycle_common;

use std::{
    fs,
    path::PathBuf,
    sync::{Arc, Mutex},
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
    mesh_attach::{AttachError, MeshAttachment, ResumeRecord, resume_path},
    ptyhost::PtyError,
};
use libredev_agent_api::{FirewallAction, FirewallDirection, FirewallProtocol, TerminalInit};
use libredev_mesh::{
    InMemoryStore, MeshAddr, Node, TcpStreamConnector,
    coordinator::{AllowAllPolicy, ConnectionHandle, Coordinator},
    dial::{DialGateway, Dialer},
    protocol as pb,
    ws::serve_bridge,
};
use libredev_mesh_proto::{
    FRAME_HELLO, FRAME_HELLO_ACK, FRAME_HELLO_NACK, FRAME_INIT, dial, read_frame, write_frame,
};
use std::sync::{
    OnceLock,
    atomic::{AtomicUsize, Ordering},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    sync::watch,
};
use uuid::Uuid;

const WAIT: Duration = Duration::from_secs(10);
const TOKEN: &str = "ldv_ag_aaaaaaaaaaaa_q6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6s";

/// The stand-in server dial key: its published JWK is the verifier's whole
/// key set, exactly as production reads it from the JWKS endpoint.
fn dial_key() -> &'static dial::DialSigningKey {
    static KEY: OnceLock<dial::DialSigningKey> = OnceLock::new();
    KEY.get_or_init(dial::DialSigningKey::generate)
}

/// A foreign key; grants signed with it must be refused by name.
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
    subject: Uuid,
    agent_id: Uuid,
    workspace_id: Uuid,
    service: &str,
    nonce: &str,
) -> String {
    let scope = dial::DialScope::for_service(agent_id, workspace_id, service).expect("valid scope");
    key.sign_dial(
        "http://dial-jwks.test",
        subject,
        scope,
        nonce,
        Uuid::new_v4(),
        chrono::Utc::now(),
        dial::DIAL_TTL_MAX,
    )
    .expect("grant signs")
}

fn grant(key: &dial::DialSigningKey, agent_id: Uuid, nonce: &str) -> String {
    scoped_grant(
        key,
        subject(),
        agent_id,
        workspace_id(),
        "terminal.v1",
        nonce,
    )
}

/// The hex session nonce of the agent's live coordinate connection. The
/// attach loop generates and binds it per session (spec 37 session
/// binding); mint-side callers - like the real server - read it from the
/// coordinator.
async fn live_session(coordinator: &libredev_mesh::Coordinator, agent_id: Uuid) -> String {
    tokio::time::timeout(WAIT, async {
        loop {
            if let Some(nonce) = coordinator.node_session_nonce(agent_id) {
                return libredev_mesh::ws::encode_session_nonce(&nonce);
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the agent holds a live coordination session")
}

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("ldv-mesh-attach-{tag}-{}", Uuid::new_v4()));
    fs::create_dir_all(&dir).expect("temp state dir");
    dir
}

/// Reserve a loopback port, release it, and hand the caller the same port for
/// both the bind and the advertised endpoint (small race, loopback only).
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

/// Record the attach attempt and refuse: a real PTY is not the point of this
/// test, reaching the attach callback through the wire path is.
#[derive(Clone, Default)]
struct AttachRecorder(Arc<Mutex<Vec<String>>>);

impl AttachRecorder {
    fn sender(&self) -> Arc<mesh::AttachSender> {
        let seen = Arc::clone(&self.0);
        Arc::new(move |init: TerminalInit| {
            seen.lock().expect("recorder lock").push(format!(
                "{}:{}:{}",
                init.session,
                init.cols,
                init.shell.as_deref().unwrap_or("-")
            ));
            let future: mesh::AttachFuture = Box::pin(async { Err(PtyError::SessionUnavailable) });
            future
        })
    }

    fn seen(&self) -> Vec<String> {
        self.0.lock().expect("recorder lock").clone()
    }
}

fn acceptor(recorder: &AttachRecorder) -> MeshAcceptor {
    // The identity binds when `MeshAttachment::prepare` parses the manifest
    // agent id; until then this verifier refuses every grant.
    let verifier = DialVerifier::new(Arc::new(StaticJwks(dial_key().jwks())));
    MeshAcceptor::new(
        Some(MeshAcceptorConfig::new(Arc::new(verifier))),
        recorder.sender(),
    )
    .expect("acceptor")
}

/// Join a fresh non-destination node and drain its Init and resume frames.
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

struct ScopedAttachment {
    agent_id: Uuid,
    session: String,
    dialer: Dialer,
    stop_tx: watch::Sender<bool>,
    running: tokio::task::JoinHandle<()>,
    firewall_api: Arc<TestApi>,
    firewall: Arc<FirewallReporter>,
}

async fn spawn_scoped_attachment(tag: &str) -> ScopedAttachment {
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

    // The mint-side view of session binding: the live coordinate
    // connection's nonce, exactly as the server's dial mint reads it.
    let session = live_session(&coordinator, agent_id).await;

    let (_, gateway_handle) = joined(&coordinator).await;
    let gateway = DialGateway::new(coordinator, gateway_handle).expect("gateway");
    let runner = gateway.clone();
    tokio::spawn(async move { runner.run().await });
    let dialer = Dialer::new(gateway, Arc::new(TcpStreamConnector::new()))
        .with_timeout(Duration::from_secs(5));
    ScopedAttachment {
        agent_id,
        session,
        dialer,
        stop_tx,
        running,
        firewall_api,
        firewall,
    }
}

async fn exchange<S>(stream: &mut S, out_kind: u8, out_payload: &[u8]) -> (u8, Vec<u8>)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let (mut reader, mut writer) = tokio::io::split(&mut *stream);
    write_frame(&mut writer, out_kind, out_payload)
        .await
        .expect("frame written");
    tokio::time::timeout(WAIT, read_frame(&mut reader))
        .await
        .expect("frame in time")
        .expect("frame transport")
        .expect("frame not eof")
}

#[tokio::test]
#[allow(clippy::too_many_lines)] // one loopback end-to-end story: attach, dial, verify, replay
async fn agent_attaches_serves_terminal_dials_and_persists_resume() {
    // Coordinator authorization is replaced by the production policy in the
    // server tests; this loopback test focuses on agent-side grant checks.
    let coordinator = Coordinator::with_policy(InMemoryStore::new(), AllowAllPolicy);
    let authority = spawn_bridge(coordinator.clone()).await;

    let port = reserve_port().await;
    let key_file = temp_dir("key").join("node.key");
    let mut cfg = config("attach", port, key_file.clone());
    cfg.url = format!("http://{authority}");

    let agent_id = Uuid::new_v4();
    let recorder = AttachRecorder::default();
    let acceptor = acceptor(&recorder);
    let (_firewall_api, firewall) = fail_open_firewall();
    assert_fail_open_policy(&firewall);
    let attachment = MeshAttachment::prepare(
        &cfg,
        &agent_id.to_string(),
        &workspace_id().to_string(),
        false,
        acceptor,
        std::sync::Arc::new(libredev_agent::stats::StatsCounters::new()),
        firewall,
    )
    .expect("prepare attaches");
    assert_eq!(
        attachment.identity().node_id(),
        agent_id,
        "the mesh node_id is the agent_id (spec 37 binding)"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = fs::metadata(&key_file)
            .expect("key file")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600, "node key is owner-only");
    }

    let (stop_tx, stop_rx) = watch::channel(false);
    let running = tokio::spawn(attachment.run(stop_rx));

    // A dialer-side subscriber sees the agent's UpsertSelf and the agent's
    // own ReadyForHandshake acknowledgement of the tunnel request (spec 08
    // destination behaviour), with the node record the attach advertised.
    let (_, watcher) = joined(&coordinator).await;
    watcher
        .send_request(&pb::CoordRequest {
            msg: Some(pb::coord_request::Msg::Subscribe(pb::Subscribe {
                node_id: agent_id.to_string(),
            })),
        })
        .await
        .expect("subscribe");
    let mut advertised = None;
    let mut saw_upsert = false;
    while advertised.is_none() || !saw_upsert {
        let response = tokio::time::timeout(WAIT, watcher.recv())
            .await
            .expect("watcher updates")
            .expect("coordinate stream");
        let Some(pb::coord_response::Msg::PeerUpdate(update)) = response.msg else {
            continue;
        };
        assert_eq!(update.node_id, agent_id.to_string());
        if update.kind == pb::peer_update::Kind::Upsert as i32 {
            saw_upsert = true;
        }
        if update.kind == pb::peer_update::Kind::ReadyForHandshake as i32 {
            advertised = update.node;
        }
    }
    let advertised = advertised.expect("ready notification carries the node");
    assert_eq!(
        advertised.mesh_addr,
        MeshAddr::from_uuid(agent_id).to_string()
    );
    assert_eq!(advertised.endpoints, vec![format!("127.0.0.1:{port}")]);

    // The gateway dials the terminal service through the coordinator record;
    // the stream lands in MeshAcceptor via the attach's DialHost.
    let (gateway_node, gateway_handle) = joined(&coordinator).await;
    let gateway = DialGateway::new(coordinator.clone(), gateway_handle).expect("gateway");
    let gateway_runner = gateway.clone();
    tokio::spawn(async move { gateway_runner.run().await });
    let dialer = Dialer::new(gateway, Arc::new(TcpStreamConnector::new()))
        .with_timeout(Duration::from_secs(5));
    assert_eq!(dialer.local_node_id(), gateway_node.node_id());

    // Grants must carry the agent's live coordination session nonce: the
    // mint-side value the server would read from its coordinator.
    let dial_nonce = live_session(&coordinator, agent_id).await;

    // Forged grant (foreign key): refused in the outer dial handshake,
    // before Accept or any terminal handshake reaches the host.
    let error = tokio::time::timeout(
        WAIT,
        dialer.dial_terminal_with_grant(
            agent_id,
            subject(),
            grant(foreign_key(), agent_id, &dial_nonce),
        ),
    )
    .await
    .expect("forged dial in time")
    .expect_err("a foreign grant must not be accepted");
    let reason = error.to_string();
    assert!(
        reason.contains("bad-signature") || reason.contains("unknown-key"),
        "refusal explains the verification failure: {reason}"
    );
    assert!(
        recorder.seen().is_empty(),
        "refusals never reach the attach"
    );

    // A grant bound to another agent is refused even from the right key.
    let error = tokio::time::timeout(
        WAIT,
        dialer.dial_terminal_with_grant(
            agent_id,
            subject(),
            grant(dial_key(), Uuid::new_v4(), &dial_nonce),
        ),
    )
    .await
    .expect("subject dial in time")
    .expect_err("a grant for another agent must not be accepted");
    assert!(
        error.to_string().contains("bad-agent"),
        "subject binding is named: {error}"
    );

    // No credential and non-terminal services are explicit denials too.
    let error = dialer
        .dial_terminal(agent_id)
        .await
        .expect_err("a missing grant must be refused");
    assert!(
        error
            .to_string()
            .contains("requires a verified one-time scoped grant")
    );
    let error = dialer
        .dial_with_grant(
            agent_id,
            "app.v1:localhost:8080",
            subject(),
            grant(dial_key(), agent_id, &dial_nonce),
        )
        .await
        .expect_err("a terminal grant must not authorize an app dial");
    assert!(error.to_string().contains("bad-service"));

    // Correct grant: HELLO_ACK, then the INIT reaches the attach
    // callback, which refuses (no PTY here) and the session ends with a nack.
    let jwt = grant(dial_key(), agent_id, &dial_nonce);
    let mut stream = tokio::time::timeout(
        WAIT,
        dialer.dial_terminal_with_grant(agent_id, subject(), jwt.clone()),
    )
    .await
    .expect("authorized dial in time")
    .expect("authorized dial succeeds");
    let hello = serde_json::to_vec(&dial::HelloDial {
        agent_id,
        subject: subject(),
        jwt: jwt.clone(),
    })
    .expect("hello json");
    let (kind, payload) = exchange(&mut stream, FRAME_HELLO, &hello).await;
    assert_eq!(kind, FRAME_HELLO_ACK);
    assert!(String::from_utf8_lossy(&payload).contains("true"));

    let session = Uuid::new_v4();
    let init = TerminalInit {
        session,
        cols: 132,
        rows: 43,
        shell: Some("bash".to_owned()),
        app: None,
        user: None,
    };
    let (kind, payload) = exchange(
        &mut stream,
        FRAME_INIT,
        &serde_json::to_vec(&init).expect("init json"),
    )
    .await;
    assert_eq!(kind, FRAME_HELLO_NACK);
    assert!(String::from_utf8_lossy(&payload).contains("unavailable"));
    let expected = format!("{session}:132:bash");
    tokio::time::timeout(WAIT, async {
        while !recorder.seen().contains(&expected) {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("attach callback recorded the terminal init");
    stream.abort();

    // One-time use: replaying the accepted grant is refused by the outer
    // authorizer even though it is still inside its expiry window.
    let error = tokio::time::timeout(
        WAIT,
        dialer.dial_terminal_with_grant(agent_id, subject(), jwt),
    )
    .await
    .expect("replay dial in time")
    .expect_err("a consumed grant must not open another stream");
    assert!(
        error.to_string().contains("replayed"),
        "replay is refused by name: {error}"
    );

    // Resume bookkeeping: token and journal cursor persisted.
    let resume_file = resume_path(&cfg.state_dir);
    let record: ResumeRecord = tokio::time::timeout(WAIT, async {
        loop {
            if let Ok(bytes) = fs::read(&resume_file)
                && let Ok(record) = serde_json::from_slice::<ResumeRecord>(&bytes)
                && record.token.is_some()
            {
                return record;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("resume record with a token");
    assert!(
        record.last_seq >= 1,
        "observed peer updates advance the cursor"
    );

    // Stop ends the loop cleanly (best-effort DeleteSelf included).
    stop_tx.send(true).expect("stop");
    tokio::time::timeout(WAIT, running)
        .await
        .expect("attach loop stops on request")
        .expect("attach task");
}

#[tokio::test]
async fn app_dials_enforce_scope_before_loopback_and_reject_replay() {
    let ScopedAttachment {
        agent_id,
        session,
        dialer,
        stop_tx,
        running,
        firewall_api,
        firewall,
    } = spawn_scoped_attachment("app").await;
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("app listener");
    let port = listener.local_addr().expect("app address").port();
    let connections = Arc::new(AtomicUsize::new(0));
    let accepted = Arc::clone(&connections);
    let app_server = tokio::spawn(async move {
        loop {
            let (mut socket, _) = listener.accept().await.expect("accept app dial");
            accepted.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut bytes = [0_u8; 4];
                if socket.read_exact(&mut bytes).await.is_ok() {
                    let _ = socket.write_all(&bytes).await;
                }
            });
        }
    });
    let service = format!("app.v1:localhost:{port}");

    // Positive: an exact subject/workspace/agent/host/port grant reaches the
    // loopback workload and carries bytes in both directions.
    let jwt = scoped_grant(
        dial_key(),
        subject(),
        agent_id,
        workspace_id(),
        &service,
        &session,
    );
    let mut stream = dialer
        .dial_with_grant(agent_id, &service, subject(), jwt.clone())
        .await
        .expect("authorized app dial");
    stream.write_all(b"ping").await.expect("write app bytes");
    let mut echoed = [0_u8; 4];
    stream.read_exact(&mut echoed).await.expect("read app echo");
    assert_eq!(&echoed, b"ping");
    stream.abort();

    // The same verified path supports a future direct CLI TCP forward. No
    // port-share row exists in this fixture; the signed workspace scope is the
    // authorization boundary.
    let tcp_service = format!("tcp.v1:localhost:{port}");
    let tcp_jwt = scoped_grant(
        dial_key(),
        subject(),
        agent_id,
        workspace_id(),
        &tcp_service,
        &session,
    );
    let mut tcp = dialer
        .dial_with_grant(agent_id, &tcp_service, subject(), tcp_jwt)
        .await
        .expect("authorized TCP forward dial");
    tcp.write_all(b"tcp!").await.expect("write TCP bytes");
    let mut tcp_echoed = [0_u8; 4];
    tcp.read_exact(&mut tcp_echoed)
        .await
        .expect("read TCP echo");
    assert_eq!(&tcp_echoed, b"tcp!");
    tcp.abort();

    // A signed range also works when the exact request fits inside it.
    let range = dial::DialScope::for_port_range(
        agent_id,
        workspace_id(),
        "tcp.v1",
        "localhost",
        port.saturating_sub(1).max(9),
        port.saturating_add(1),
    )
    .expect("valid port range");
    let range_jwt = dial_key()
        .sign_dial(
            "http://dial-jwks.test",
            subject(),
            range,
            session.clone(),
            Uuid::new_v4(),
            chrono::Utc::now(),
            dial::DIAL_TTL_MAX,
        )
        .expect("range grant signs");
    let mut ranged = dialer
        .dial_with_grant(agent_id, &tcp_service, subject(), range_jwt)
        .await
        .expect("in-range TCP forward dial");
    ranged.write_all(b"rng!").await.expect("write ranged bytes");
    let mut ranged_echo = [0_u8; 4];
    ranged
        .read_exact(&mut ranged_echo)
        .await
        .expect("read ranged echo");
    assert_eq!(&ranged_echo, b"rng!");
    ranged.abort();

    // The app grant was consumed at acceptance; there is no HELLO second chance.
    let error = dialer
        .dial_with_grant(agent_id, &service, subject(), jwt)
        .await
        .expect_err("replayed app grant must deny");
    assert!(error.to_string().contains("replayed"), "{error}");

    // The same signed grant cannot be used for another authenticated subject.
    let jwt = scoped_grant(
        dial_key(),
        subject(),
        agent_id,
        workspace_id(),
        &service,
        &session,
    );
    let error = dialer
        .dial_with_grant(agent_id, &service, Uuid::new_v4(), jwt)
        .await
        .expect_err("cross-user app dial must deny");
    assert!(error.to_string().contains("bad-subject"), "{error}");

    // A grant for another workspace cannot be used at this manifest boundary.
    let jwt = scoped_grant(
        dial_key(),
        subject(),
        agent_id,
        Uuid::new_v4(),
        &service,
        &session,
    );
    let error = dialer
        .dial_with_grant(agent_id, &service, subject(), jwt)
        .await
        .expect_err("cross-workspace app dial must deny");
    assert!(error.to_string().contains("bad-workspace"), "{error}");

    // Nor can a grant minted for a different target agent be substituted.
    let jwt = scoped_grant(
        dial_key(),
        subject(),
        Uuid::new_v4(),
        workspace_id(),
        &service,
        &session,
    );
    let error = dialer
        .dial_with_grant(agent_id, &service, subject(), jwt)
        .await
        .expect_err("cross-agent app dial must deny");
    assert!(error.to_string().contains("bad-agent"), "{error}");

    // The request port must be inside the signed range, not merely a valid port.
    let wrong_port = if port == 9 { 10 } else { 9 };
    let wrong_service = format!("app.v1:localhost:{wrong_port}");
    let jwt = scoped_grant(
        dial_key(),
        subject(),
        agent_id,
        workspace_id(),
        &service,
        &session,
    );
    let error = dialer
        .dial_with_grant(agent_id, &wrong_service, subject(), jwt)
        .await
        .expect_err("out-of-scope app port must deny");
    assert!(error.to_string().contains("bad-port"), "{error}");

    // A correctly scoped grant from an untrusted key is still forged.
    let jwt = scoped_grant(
        foreign_key(),
        subject(),
        agent_id,
        workspace_id(),
        &service,
        &session,
    );
    let error = dialer
        .dial_with_grant(agent_id, &service, subject(), jwt)
        .await
        .expect_err("forged app grant must deny");
    let reason = error.to_string();
    assert!(
        reason.contains("bad-signature") || reason.contains("unknown-key"),
        "{reason}"
    );

    app_server.abort();
    assert_eq!(
        connections.load(Ordering::SeqCst),
        3,
        "only the authorized app, TCP, and in-range TCP dials may reach loopback"
    );

    // Compile-contract and wire-request proof for gate 156: the seventh
    // prepare argument is the reporter that observed these real app dials.
    // The fresh engine is disabled/unpublished with a deny default, so these
    // are intentional unattributed fail-open allows, not an allow-all policy.
    tokio::time::timeout(WAIT, async {
        while firewall.pending_len() < 3 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("all authorized app dials reach the shared reporter");
    firewall.flush().await.expect("report fail-open app dials");
    let requests = firewall_api.firewall_reports();
    assert_eq!(requests.len(), 1, "three decisions fit in one request");
    let request = &requests[0];
    assert_eq!(request.session_id, FIREWALL_SESSION_ID);
    assert_eq!(request.confined_process_name, FIREWALL_PROCESS_NAME);
    assert_eq!(request.logs.len(), 3);
    for (sequence, log) in request.logs.iter().enumerate() {
        assert_eq!(
            log.sequence_number,
            i64::try_from(sequence).expect("test sequence fits")
        );
        assert_eq!(log.action, FirewallAction::Allow);
        assert_eq!(log.protocol, FirewallProtocol::Tcp);
        assert_eq!(log.direction, FirewallDirection::Outbound);
        assert_eq!(log.destination, format!("127.0.0.1:{port}"));
        assert_eq!(log.port, Some(port));
        assert_eq!(log.matched_rule.as_deref(), None);
    }

    stop_tx.send(true).expect("stop attachment");
    tokio::time::timeout(WAIT, running)
        .await
        .expect("attachment stops")
        .expect("attachment task");
}

#[tokio::test]
async fn key_file_bound_to_another_agent_refuses_and_input_validation_is_honest() {
    let recorder = AttachRecorder::default();
    let key_file = temp_dir("bind").join("node.key");
    let cfg = config("bind", 0, key_file.clone());
    let (_firewall_api, firewall) = fail_open_firewall();
    assert_fail_open_policy(&firewall);

    let first = Uuid::new_v4();
    let attachment = MeshAttachment::prepare(
        &cfg,
        &first.to_string(),
        &workspace_id().to_string(),
        true,
        acceptor(&recorder),
        std::sync::Arc::new(libredev_agent::stats::StatsCounters::new()),
        Arc::clone(&firewall),
    )
    .expect("first prepare");
    assert_eq!(attachment.identity().node_id(), first);
    drop(attachment);

    let error = MeshAttachment::prepare(
        &cfg,
        &Uuid::new_v4().to_string(),
        &workspace_id().to_string(),
        true,
        acceptor(&recorder),
        std::sync::Arc::new(libredev_agent::stats::StatsCounters::new()),
        Arc::clone(&firewall),
    )
    .expect_err("a foreign key file is never reused");
    assert!(
        error.to_string().contains("belongs to node"),
        "binding refusal names the conflict: {error}"
    );

    let error = MeshAttachment::prepare(
        &cfg,
        "not-a-uuid",
        &workspace_id().to_string(),
        true,
        acceptor(&recorder),
        std::sync::Arc::new(libredev_agent::stats::StatsCounters::new()),
        Arc::clone(&firewall),
    )
    .expect_err("agent ids are UUIDs");
    assert!(matches!(error, AttachError::InvalidAgentId(_)));

    let error = MeshAttachment::prepare(
        &cfg,
        &first.to_string(),
        "not-a-uuid",
        true,
        acceptor(&recorder),
        std::sync::Arc::new(libredev_agent::stats::StatsCounters::new()),
        Arc::clone(&firewall),
    )
    .expect_err("workspace ids are UUIDs");
    assert!(matches!(error, AttachError::InvalidWorkspaceId(_)));

    let mut bad_listen = cfg.clone();
    bad_listen.mesh_listen = "not-an-address".to_owned();
    let error = MeshAttachment::prepare(
        &bad_listen,
        &Uuid::new_v4().to_string(),
        &workspace_id().to_string(),
        true,
        acceptor(&recorder),
        std::sync::Arc::new(libredev_agent::stats::StatsCounters::new()),
        Arc::clone(&firewall),
    )
    .expect_err("listen must parse");
    assert!(matches!(error, AttachError::InvalidListen(_)));
}
