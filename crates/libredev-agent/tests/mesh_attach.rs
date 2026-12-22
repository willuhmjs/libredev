//! Mesh attach loop over loopback: a real [`MeshAttachment`] (bound dial
//! listener, agent_id-bound node key, coordination WebSocket client) joins a
//! live [`Coordinator`] through the embedded bridge, acknowledges a tunnel
//! request, and answers a gateway terminal dial all the way into the
//! [`libredev_agent::mesh`] acceptance path. No root, no host `tun` device.

use std::{
    fs,
    path::PathBuf,
    sync::{Arc, Mutex},
    time::Duration,
};

use libredev_agent::{
    config::AgentConfig,
    mesh::{self, DialVerifier, MeshAcceptor, MeshAcceptorConfig, StaticJwks},
    mesh_attach::{AttachError, MeshAttachment, ResumeRecord, resume_path},
    ptyhost::PtyError,
};
use libredev_agent_api::TerminalInit;
use libredev_mesh::{
    MeshAddr, Node, TcpStreamConnector,
    coordinator::{ConnectionHandle, Coordinator},
    dial::{DialGateway, Dialer},
    protocol as pb,
    ws::serve_bridge,
};
use libredev_mesh_proto::{
    FRAME_HELLO, FRAME_HELLO_ACK, FRAME_HELLO_NACK, FRAME_INIT, dial, read_frame, write_frame,
};
use std::sync::OnceLock;
use tokio::{net::TcpListener, sync::watch};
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

fn grant(key: &dial::DialSigningKey, subject: Uuid) -> String {
    key.sign_dial(
        "http://dial-jwks.test",
        subject,
        Uuid::new_v4().to_string(),
        Uuid::new_v4(),
        chrono::Utc::now(),
        dial::DIAL_TTL_MAX,
    )
    .expect("grant signs")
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
    let coordinator = Coordinator::default();
    let authority = spawn_bridge(coordinator.clone()).await;

    let port = reserve_port().await;
    let key_file = temp_dir("key").join("node.key");
    let mut cfg = config("attach", port, key_file.clone());
    cfg.url = format!("http://{authority}");

    let agent_id = Uuid::new_v4();
    let recorder = AttachRecorder::default();
    let acceptor = acceptor(&recorder);
    let attachment = MeshAttachment::prepare(&cfg, &agent_id.to_string(), false, acceptor)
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

    // Forged grant (foreign key): refused before the terminal host is
    // reached, with the verification failure named in the nack reason.
    let mut stream = tokio::time::timeout(WAIT, dialer.dial_terminal(agent_id))
        .await
        .expect("terminal dial in time")
        .expect("terminal dial succeeds");
    let hello = serde_json::to_vec(&dial::HelloDial {
        agent_id,
        jwt: grant(foreign_key(), agent_id),
    })
    .expect("hello json");
    let (kind, payload) = exchange(&mut stream, FRAME_HELLO, &hello).await;
    assert_eq!(kind, FRAME_HELLO_NACK);
    let reason = String::from_utf8_lossy(&payload).to_string();
    assert!(
        reason.contains("bad-signature") || reason.contains("unknown-key"),
        "nack explains the refusal: {reason}"
    );
    assert!(
        recorder.seen().is_empty(),
        "refusals never reach the attach"
    );
    stream.abort();

    // A grant bound to another agent is refused even from the right key.
    let mut stream = tokio::time::timeout(WAIT, dialer.dial_terminal(agent_id))
        .await
        .expect("subject dial in time")
        .expect("subject dial succeeds");
    let hello = serde_json::to_vec(&dial::HelloDial {
        agent_id,
        jwt: grant(dial_key(), Uuid::new_v4()),
    })
    .expect("hello json");
    let (kind, payload) = exchange(&mut stream, FRAME_HELLO, &hello).await;
    assert_eq!(kind, FRAME_HELLO_NACK);
    assert!(
        String::from_utf8_lossy(&payload)
            .to_string()
            .contains("bad-subject"),
        "subject binding is named: {payload:?}"
    );
    stream.abort();

    // Correct grant: HELLO_ACK, then the INIT reaches the attach
    // callback, which refuses (no PTY here) and the session ends with a nack.
    let jwt = grant(dial_key(), agent_id);
    let mut stream = tokio::time::timeout(WAIT, dialer.dial_terminal(agent_id))
        .await
        .expect("second dial in time")
        .expect("second dial succeeds");
    let hello = serde_json::to_vec(&dial::HelloDial {
        agent_id,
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

    // One-time use: replaying the accepted grant is refused by name even
    // though it is still inside its expiry window.
    let mut stream = tokio::time::timeout(WAIT, dialer.dial_terminal(agent_id))
        .await
        .expect("replay dial in time")
        .expect("replay dial succeeds");
    let hello = serde_json::to_vec(&dial::HelloDial { agent_id, jwt }).expect("hello json");
    let (kind, payload) = exchange(&mut stream, FRAME_HELLO, &hello).await;
    assert_eq!(kind, FRAME_HELLO_NACK);
    assert!(
        String::from_utf8_lossy(&payload)
            .to_string()
            .contains("replayed"),
        "replay is refused by name: {payload:?}"
    );
    stream.abort();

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
async fn key_file_bound_to_another_agent_refuses_and_input_validation_is_honest() {
    let recorder = AttachRecorder::default();
    let key_file = temp_dir("bind").join("node.key");
    let cfg = config("bind", 0, key_file.clone());

    let first = Uuid::new_v4();
    let attachment = MeshAttachment::prepare(&cfg, &first.to_string(), true, acceptor(&recorder))
        .expect("first prepare");
    assert_eq!(attachment.identity().node_id(), first);
    drop(attachment);

    let error =
        MeshAttachment::prepare(&cfg, &Uuid::new_v4().to_string(), true, acceptor(&recorder))
            .expect_err("a foreign key file is never reused");
    assert!(
        error.to_string().contains("belongs to node"),
        "binding refusal names the conflict: {error}"
    );

    let error = MeshAttachment::prepare(&cfg, "not-a-uuid", true, acceptor(&recorder))
        .expect_err("agent ids are UUIDs");
    assert!(matches!(error, AttachError::InvalidAgentId(_)));

    let mut bad_listen = cfg.clone();
    bad_listen.mesh_listen = "not-an-address".to_owned();
    let error = MeshAttachment::prepare(
        &bad_listen,
        &Uuid::new_v4().to_string(),
        true,
        acceptor(&recorder),
    )
    .expect_err("listen must parse");
    assert!(matches!(error, AttachError::InvalidListen(_)));
}
