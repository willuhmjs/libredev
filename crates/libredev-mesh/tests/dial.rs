//! Dial substrate end-to-end tests: coordination, handshake, honest
//! refusals, timeouts, and graceful close.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use libredev_mesh::coordinator::{AllowAllPolicy, ConnectionHandle, Coordinator, FrameOutcome};
use libredev_mesh::dial::{
    AllowAllDials, DialAuthorizer, DialError, DialErrorKind, DialGateway, DialHandler, DialHost,
    DialRejectCode, DialRequest, Dialer, InProcessMesh, IncomingDial, TERMINAL_SERVICE,
};
use libredev_mesh::protocol as pb;
use libredev_mesh::{InMemoryStore, Node};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use uuid::Uuid;

const WAIT: Duration = Duration::from_secs(5);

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

/// Destination that leaves instead of acknowledging.
fn spawn_leaving_agent(handle: ConnectionHandle) {
    tokio::spawn(async move {
        loop {
            let Ok(response) = handle.recv().await else {
                return;
            };
            if let Some(pb::coord_response::Msg::PeerUpdate(update)) = response.msg
                && update.kind == pb::peer_update::Kind::Upsert as i32
            {
                let _ = handle
                    .send_request(&request(pb::coord_request::Msg::DeleteSelf(
                        pb::DeleteSelf {
                            reason: "stopping".into(),
                        },
                    )))
                    .await;
                return;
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
        let mut buf = [0u8; 128];
        loop {
            let read = stream
                .read(&mut buf)
                .await
                .map_err(|error| DialError::from_io(&error))?;
            if read == 0 {
                break;
            }
            stream
                .write_all(&buf[..read])
                .await
                .map_err(|error| DialError::from_io(&error))?;
        }
        Ok(())
    }
}

struct DenyAll;

#[async_trait]
impl DialAuthorizer for DenyAll {
    async fn authorize(
        &self,
        _service: &str,
        _source: Uuid,
        _destination: Uuid,
    ) -> Result<(), DialError> {
        Err(DialError::refused(
            DialRejectCode::NotPermitted,
            "policy denies terminal sessions",
        ))
    }
}

async fn dialer_only(coordinator: &Coordinator, mesh: &InProcessMesh, timeout: Duration) -> Dialer {
    let (_source, source_handle) = joined(coordinator, false).await;
    let gateway = DialGateway::new(coordinator.clone(), source_handle).expect("gateway");
    let _pump = Arc::new(gateway.clone()).spawn();
    Dialer::new(gateway, Arc::new(mesh.clone())).with_timeout(timeout)
}

#[tokio::test]
async fn dial_round_trip_and_graceful_close() {
    let coordinator = Coordinator::with_policy(InMemoryStore::new(), AllowAllPolicy);
    let (agent, agent_handle) = joined(&coordinator, true).await;
    spawn_ack_agent(agent_handle);

    let mesh = InProcessMesh::new();
    let listener = mesh.register(agent.node_id()).expect("register");
    let host = Arc::new(
        DialHost::new(agent.node_id(), Arc::new(EchoHost) as Arc<dyn DialHandler>)
            .with_authorizer(Arc::new(AllowAllDials)),
    );
    let _serve = host
        .clone()
        .spawn(Arc::new(listener) as Arc<dyn libredev_mesh::dial::StreamListener>);

    let dialer = dialer_only(&coordinator, &mesh, WAIT).await;
    let mut stream = dialer
        .dial_terminal(agent.node_id())
        .await
        .expect("dial accepted");
    assert_eq!(stream.peer_node_id(), agent.node_id());
    assert_eq!(stream.local_node_id(), dialer.local_node_id());
    assert_eq!(stream.service(), TERMINAL_SERVICE);

    stream.write_all(b"hello mesh").await.expect("write");
    let mut echoed = [0u8; 10];
    stream.read_exact(&mut echoed).await.expect("read echo");
    assert_eq!(&echoed, b"hello mesh");

    stream.graceful_close(WAIT).await.expect("graceful close");
}

#[tokio::test]
async fn unknown_destination_is_unavailable() {
    let coordinator = Coordinator::with_policy(InMemoryStore::new(), AllowAllPolicy);
    let mesh = InProcessMesh::new();
    let dialer = dialer_only(&coordinator, &mesh, WAIT).await;
    let error = dialer
        .dial(Uuid::new_v4(), TERMINAL_SERVICE)
        .await
        .expect_err("unknown node must not dial");
    assert_eq!(error.kind(), DialErrorKind::Unavailable);
}

#[tokio::test]
async fn destination_without_acknowledgement_times_out() {
    let coordinator = Coordinator::with_policy(InMemoryStore::new(), AllowAllPolicy);
    let (agent, _agent_handle) = joined(&coordinator, true).await;
    let mesh = InProcessMesh::new();
    let dialer = dialer_only(&coordinator, &mesh, Duration::from_millis(300)).await;
    let error = dialer
        .dial(agent.node_id(), TERMINAL_SERVICE)
        .await
        .expect_err("silent destination must not dial");
    assert_eq!(error.kind(), DialErrorKind::Timeout);
}

#[tokio::test]
async fn unknown_service_is_refused() {
    let coordinator = Coordinator::with_policy(InMemoryStore::new(), AllowAllPolicy);
    let (agent, agent_handle) = joined(&coordinator, true).await;
    spawn_ack_agent(agent_handle);
    let mesh = InProcessMesh::new();
    let listener = mesh.register(agent.node_id()).expect("register");
    let host = Arc::new(DialHost::new(
        agent.node_id(),
        Arc::new(EchoHost) as Arc<dyn DialHandler>,
    ));
    let _serve = host
        .clone()
        .spawn(Arc::new(listener) as Arc<dyn libredev_mesh::dial::StreamListener>);

    let dialer = dialer_only(&coordinator, &mesh, WAIT).await;
    let error = dialer
        .dial(agent.node_id(), "not-a-service")
        .await
        .expect_err("unknown service must be refused");
    assert_eq!(error.kind(), DialErrorKind::Refused);
    assert!(matches!(
        error,
        DialError::Refused {
            code: DialRejectCode::UnknownService,
            ..
        }
    ));
}

#[tokio::test]
async fn denied_authorization_is_refused() {
    let coordinator = Coordinator::with_policy(InMemoryStore::new(), AllowAllPolicy);
    let (agent, agent_handle) = joined(&coordinator, true).await;
    spawn_ack_agent(agent_handle);
    let mesh = InProcessMesh::new();
    let listener = mesh.register(agent.node_id()).expect("register");
    let host = Arc::new(
        DialHost::new(agent.node_id(), Arc::new(EchoHost) as Arc<dyn DialHandler>)
            .with_authorizer(Arc::new(DenyAll)),
    );
    let _serve = host
        .clone()
        .spawn(Arc::new(listener) as Arc<dyn libredev_mesh::dial::StreamListener>);

    let dialer = dialer_only(&coordinator, &mesh, WAIT).await;
    let error = dialer
        .dial(agent.node_id(), TERMINAL_SERVICE)
        .await
        .expect_err("policy denial must surface");
    assert!(matches!(
        error,
        DialError::Refused {
            code: DialRejectCode::NotPermitted,
            ..
        }
    ));
}

#[tokio::test]
async fn dial_host_defaults_to_deny_even_when_coordination_allows() {
    let coordinator = Coordinator::with_policy(InMemoryStore::new(), AllowAllPolicy);
    let (agent, agent_handle) = joined(&coordinator, true).await;
    spawn_ack_agent(agent_handle);
    let mesh = InProcessMesh::new();
    let listener = mesh.register(agent.node_id()).expect("register");
    let host = Arc::new(DialHost::new(
        agent.node_id(),
        Arc::new(EchoHost) as Arc<dyn DialHandler>,
    ));
    let _serve = host
        .clone()
        .spawn(Arc::new(listener) as Arc<dyn libredev_mesh::dial::StreamListener>);

    let dialer = dialer_only(&coordinator, &mesh, WAIT).await;
    let error = dialer
        .dial_terminal(agent.node_id())
        .await
        .expect_err("the default host must not accept a dial");
    assert!(matches!(
        error,
        DialError::Refused {
            code: DialRejectCode::NotPermitted,
            ..
        }
    ));
}

#[tokio::test]
async fn peer_disconnect_fails_waiting_dial_as_unavailable() {
    let coordinator = Coordinator::with_policy(InMemoryStore::new(), AllowAllPolicy);
    let (agent, agent_handle) = joined(&coordinator, true).await;
    spawn_leaving_agent(agent_handle);
    let mesh = InProcessMesh::new();
    let dialer = dialer_only(&coordinator, &mesh, WAIT).await;
    let error = dialer
        .dial(agent.node_id(), TERMINAL_SERVICE)
        .await
        .expect_err("disconnected peer must not dial");
    assert_eq!(error.kind(), DialErrorKind::Unavailable);
    assert!(
        error.to_string().contains("stopping"),
        "disconnect reason must survive: {error}"
    );
}

#[test]
fn dial_request_debug_redacts_the_grant() {
    let request = DialRequest {
        dial_id: 7,
        source: Uuid::new_v4(),
        subject: Uuid::new_v4(),
        destination: Uuid::new_v4(),
        service: TERMINAL_SERVICE.to_owned(),
        grant: Some("secret-jwt-material".to_owned()),
    };
    let debug = format!("{request:?}");
    assert!(debug.contains("<redacted>"));
    assert!(!debug.contains("secret-jwt-material"));
}

#[tokio::test]
async fn misrouted_stream_is_refused_by_the_host() {
    let coordinator = Coordinator::with_policy(InMemoryStore::new(), AllowAllPolicy);
    let (agent, agent_handle) = joined(&coordinator, true).await;
    spawn_ack_agent(agent_handle);
    let mesh = InProcessMesh::new();
    let listener = mesh.register(agent.node_id()).expect("register");
    // The host answers for a different node than the registry endpoint.
    let host = Arc::new(DialHost::new(
        Uuid::new_v4(),
        Arc::new(EchoHost) as Arc<dyn DialHandler>,
    ));
    let _serve = host
        .clone()
        .spawn(Arc::new(listener) as Arc<dyn libredev_mesh::dial::StreamListener>);

    let dialer = dialer_only(&coordinator, &mesh, WAIT).await;
    let error = dialer
        .dial(agent.node_id(), TERMINAL_SERVICE)
        .await
        .expect_err("misrouted dial must be refused");
    assert!(matches!(
        error,
        DialError::Refused {
            code: DialRejectCode::NotPermitted,
            ..
        }
    ));
}
