//! Proof tests for the mesh terminal dial adapter (spec 37, Option A).
//!
//! A hand-written fake agent speaks the wire protocol documented in
//! `crates/libredev-agent/src/mesh.rs` over an in-memory `tokio::io::duplex`
//! pair, so these tests pin the real byte layout without depending on the
//! agent crate. The `HELLO` now carries a one-time dial grant; the fake
//! agents here verify it with the shared codec, exactly as the real agent
//! does against the server's published JWKS.

use std::{future::Future, pin::Pin, sync::Mutex, time::Duration};

use async_trait::async_trait;
use libredev_agent_api::{TerminalControl, TerminalInit, encode_terminal_init};
use libredev_mesh::coordinator::{AllowAllPolicy, ConnectionHandle};
use libredev_mesh::dial::{
    AllowAllDials, ByteStream, DialError, DialHandler, DialHost, DialRejectCode, IncomingDial,
    MeshStream, StreamListener, TERMINAL_SERVICE,
};
use libredev_mesh::protocol as pb;
use libredev_mesh::{Coordinator, DialGateway, Dialer, InMemoryStore, InProcessMesh, Node};
use libredev_mesh_proto::dial::{
    DIAL_TTL_MAX, DialExpectations, DialScope, DialSigningKey, HelloDial, verify_dial_jwt,
};
use libredev_server::terminal::{PtyCommand, PtyConnection, PtyDial, PtyDialError, PtyEvent};
use libredev_server::terminal_mesh::{
    DialGrantSource, DialMintError, DialTicket, FRAME_CONTROL, FRAME_HELLO, FRAME_HELLO_ACK,
    FRAME_HELLO_NACK, FRAME_INIT, FRAME_INPUT, FRAME_OUTPUT, FRAME_RESIZE, MAX_FRAME_BYTES,
    MeshPtyDial, TerminalDialBackend, encode_frame,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, DuplexStream},
    task::JoinHandle,
};
use uuid::Uuid;

const MAX_TICK: Duration = Duration::from_secs(10);

fn test_subject() -> Uuid {
    Uuid::parse_str("af6e8f0c-0000-4000-8000-000000000001").expect("test subject")
}

fn test_workspace() -> Uuid {
    Uuid::parse_str("af6e8f0c-0000-4000-8000-000000000002").expect("test workspace")
}

/// Grants minted with a fresh ephemeral key, mirroring the production
/// `terminal_auth` minter. The last minted JWT is recorded so denial tests
/// can assert it never leaks into error text.
struct TestGrants {
    key: DialSigningKey,
    last: Mutex<Option<String>>,
}

impl TestGrants {
    fn new() -> Self {
        Self {
            key: DialSigningKey::generate(),
            last: Mutex::new(None),
        }
    }
}

#[async_trait]
impl DialGrantSource for TestGrants {
    async fn grant_for(&self, agent_id: Uuid) -> Result<DialTicket, DialMintError> {
        let now = chrono::Utc::now();
        let jwt = self
            .key
            .sign_dial(
                "https://terminal.test",
                test_subject(),
                DialScope::terminal(agent_id, test_workspace()),
                "test-nonce",
                Uuid::new_v4(),
                now,
                DIAL_TTL_MAX,
            )
            .map_err(|error| DialMintError::internal(error.to_string()))?;
        *self.last.lock().expect("grant lock") = Some(jwt.clone());
        Ok(DialTicket {
            jwt,
            subject: test_subject(),
            expires_at: now + DIAL_TTL_MAX,
        })
    }
}

/// Reads one `type:u8 | length:u32be | payload` frame from the test side,
/// independently of the adapter's codec so a shared bug cannot pass.
async fn read_wire_frame<S>(stream: &mut S) -> (u8, Vec<u8>)
where
    S: tokio::io::AsyncRead + Unpin,
{
    let kind = stream.read_u8().await.expect("frame type byte");
    let length = stream.read_u32().await.expect("frame length");
    let mut payload = vec![0_u8; usize::try_from(length).expect("length fits usize")];
    stream
        .read_exact(&mut payload)
        .await
        .expect("frame payload");
    (kind, payload)
}

async fn write_wire_frame<S>(stream: &mut S, kind: u8, payload: &[u8])
where
    S: tokio::io::AsyncWrite + Unpin,
{
    stream.write_u8(kind).await.expect("frame type");
    stream
        .write_u32(u32::try_from(payload.len()).expect("payload fits u32"))
        .await
        .expect("frame length");
    stream.write_all(payload).await.expect("frame payload");
    stream.flush().await.expect("frame flush");
}

/// Decode the hello exactly as the agent's verifier would: strict payload,
/// full grant verification against the published keys, bound to `agent_id`.
fn expect_valid_hello(payload: &[u8], agent_id: Uuid, grants: &TestGrants) -> HelloDial {
    let hello: HelloDial = serde_json::from_slice(payload).expect("hello json");
    assert_eq!(hello.agent_id, agent_id, "hello names the dial target");
    assert_eq!(
        hello.subject,
        test_subject(),
        "hello names the authenticated user"
    );
    let claims = verify_dial_jwt(
        &hello.jwt,
        &grants.key.jwks(),
        &DialExpectations {
            issuer: Some("https://terminal.test".to_owned()),
            subject: test_subject(),
            scope: DialScope::terminal(agent_id, test_workspace()),
            nonce: Some("test-nonce".to_owned()),
        },
        chrono::Utc::now(),
    )
    .expect("HELLO carries a grant that verifies against the published keys");
    assert_eq!(claims.sub, test_subject());
    assert_eq!(claims.scope.agent_id, agent_id);
    assert_eq!(claims.scope.workspace_id, test_workspace());
    hello
}

type Responder = Box<dyn FnOnce(DuplexStream) -> Pin<Box<dyn Future<Output = ()> + Send>> + Send>;

struct FakeBackend {
    failure: Option<DialError>,
    responder: Mutex<Option<Responder>>,
    sessions: Mutex<Vec<JoinHandle<()>>>,
    presented_grants: Mutex<Vec<String>>,
}

impl FakeBackend {
    fn responding(
        responder: impl FnOnce(DuplexStream) -> Pin<Box<dyn Future<Output = ()> + Send>>
        + Send
        + 'static,
    ) -> Self {
        Self {
            failure: None,
            responder: Mutex::new(Some(Box::new(responder))),
            sessions: Mutex::new(Vec::new()),
            presented_grants: Mutex::new(Vec::new()),
        }
    }

    fn failing(error: DialError) -> Self {
        Self {
            failure: Some(error),
            responder: Mutex::new(None),
            sessions: Mutex::new(Vec::new()),
            presented_grants: Mutex::new(Vec::new()),
        }
    }

    /// Hands back the spawned fake-agent tasks so tests fail loudly when a
    /// wire assertion inside the responder trips, and only complete once the
    /// fake agent observed the adapter closing the stream.
    fn take_sessions(&self) -> Vec<JoinHandle<()>> {
        std::mem::take(&mut *self.sessions.lock().expect("fake backend lock"))
    }
}

#[async_trait]
impl TerminalDialBackend for FakeBackend {
    async fn dial_terminal(&self, agent_id: Uuid) -> Result<MeshStream, DialError> {
        if let Some(error) = &self.failure {
            return Err(error.clone());
        }
        let (client, agent_side) = tokio::io::duplex(64 * 1024);
        let responder = self.responder.lock().expect("fake backend lock").take();
        if let Some(responder) = responder {
            let handle = tokio::spawn(responder(agent_side));
            self.sessions
                .lock()
                .expect("fake backend lock")
                .push(handle);
        }
        // Let the fake agent observe the fresh stream before the hello.
        tokio::task::yield_now().await;
        Ok(MeshStream::new(
            ByteStream::new(client),
            Uuid::new_v4(),
            agent_id,
            TERMINAL_SERVICE,
            1,
        ))
    }

    async fn dial_terminal_with_grant(
        &self,
        agent_id: Uuid,
        subject: Uuid,
        grant: &str,
    ) -> Result<MeshStream, DialError> {
        assert_eq!(subject, test_subject());
        self.presented_grants
            .lock()
            .expect("presented grant lock")
            .push(grant.to_owned());
        self.dial_terminal(agent_id).await
    }
}

async fn next_event(connection: &mut PtyConnection) -> Option<PtyEvent> {
    tokio::time::timeout(MAX_TICK, connection.events.recv())
        .await
        .expect("an event arrives within the test deadline")
}

async fn drain_sessions(backend: &FakeBackend) {
    for session in backend.take_sessions() {
        tokio::time::timeout(MAX_TICK, session)
            .await
            .expect("fake agent finishes within the test deadline")
            .expect("fake agent spoke the protocol without tripping an assertion");
    }
}

/// Fake agent for the `echo` shape: verify the grant, attach, echo one
/// input, then exit, and finally wait for the adapter to close the stream.
fn fake_agent(
    agent_id: Uuid,
    session: Uuid,
    grants: std::sync::Arc<TestGrants>,
) -> impl FnOnce(DuplexStream) -> Pin<Box<dyn Future<Output = ()> + Send>> {
    move |mut stream: DuplexStream| {
        Box::pin(async move {
            let (kind, payload) = read_wire_frame(&mut stream).await;
            assert_eq!(kind, FRAME_HELLO, "the adapter greets with HELLO");
            expect_valid_hello(&payload, agent_id, &grants);
            write_wire_frame(&mut stream, FRAME_HELLO_ACK, br#"{"ok":true}"#).await;

            let (kind, payload) = read_wire_frame(&mut stream).await;
            assert_eq!(kind, FRAME_INIT);
            let decoded: TerminalInit = serde_json::from_slice(&payload)
                .expect("INIT carries the TerminalInit JSON document the agent wire expects");
            assert_eq!(decoded, TerminalInit::new(session, 80, 24));

            let ready =
                serde_json::to_vec(&TerminalControl::Ready { session }).expect("ready json");
            write_wire_frame(&mut stream, FRAME_CONTROL, &ready).await;

            let (kind, payload) = read_wire_frame(&mut stream).await;
            assert_eq!(kind, FRAME_INPUT);
            write_wire_frame(&mut stream, FRAME_OUTPUT, &payload).await;
            let exit =
                serde_json::to_vec(&TerminalControl::Exit { code: Some(0) }).expect("exit json");
            write_wire_frame(&mut stream, FRAME_CONTROL, &exit).await;

            // Exit on stdin close: half of `echo` is done, so wait for the
            // adapter to drop (close) the stream before hanging up too.
            let mut scratch = [0_u8; 64];
            loop {
                match stream.read(&mut scratch).await {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
            }
        })
    }
}

#[tokio::test]
async fn ready_output_exit_flow_with_real_wire() {
    let agent_id = Uuid::new_v4();
    let session = Uuid::new_v4();
    let grants = std::sync::Arc::new(TestGrants::new());
    let backend = std::sync::Arc::new(FakeBackend::responding(fake_agent(
        agent_id,
        session,
        std::sync::Arc::clone(&grants),
    )));
    let dial = MeshPtyDial::new(
        std::sync::Arc::clone(&backend) as std::sync::Arc<dyn TerminalDialBackend>,
        std::sync::Arc::clone(&grants) as std::sync::Arc<dyn DialGrantSource>,
    );
    let mut connection = dial.dial(agent_id).await.expect("dial succeeds");
    assert_eq!(
        *backend
            .presented_grants
            .lock()
            .expect("presented grant lock"),
        vec![
            grants
                .last
                .lock()
                .expect("grant lock")
                .clone()
                .expect("minted grant")
        ],
        "the same verified grant is presented in the outer dial request"
    );

    let init = TerminalInit::new(session, 80, 24);
    let init_frame = encode_terminal_init(&init).expect("init encodes");
    connection
        .commands
        .send(PtyCommand::Init(init_frame))
        .await
        .expect("init queued");
    assert_eq!(
        next_event(&mut connection).await,
        Some(PtyEvent::Ready { session }),
        "Ready arrives first"
    );

    connection
        .commands
        .send(PtyCommand::Input(b"echo hello\n".to_vec()))
        .await
        .expect("input queued");
    assert_eq!(
        next_event(&mut connection).await,
        Some(PtyEvent::Output(b"echo hello\n".to_vec())),
        "INPUT echoes back as OUTPUT with identical payload"
    );
    assert_eq!(
        next_event(&mut connection).await,
        Some(PtyEvent::Exit { code: Some(0) }),
        "the explicit exit follows the echo"
    );

    drop(connection);
    drain_sessions(&backend).await;
}

/// Fake agent that verifies the hello and then refuses. With `echo_grant`
/// the reason also repeats the presented grant, which the adapter must
/// strip; without it the reason carries no secret at all.
fn nack_agent(
    agent_id: Uuid,
    grants: std::sync::Arc<TestGrants>,
    reason: String,
    echo_grant: bool,
) -> impl FnOnce(DuplexStream) -> Pin<Box<dyn Future<Output = ()> + Send>> {
    move |mut stream: DuplexStream| {
        Box::pin(async move {
            let (kind, payload) = read_wire_frame(&mut stream).await;
            assert_eq!(kind, FRAME_HELLO);
            let hello = expect_valid_hello(&payload, agent_id, &grants);
            let detail = if echo_grant {
                format!("{reason} {}", hello.jwt)
            } else {
                reason.clone()
            };
            let body = serde_json::json!({ "ok": false, "reason": detail }).to_string();
            write_wire_frame(&mut stream, FRAME_HELLO_NACK, body.as_bytes()).await;
        })
    }
}

#[tokio::test]
async fn hello_nack_refuses_with_a_sanitized_reason() {
    let agent_id = Uuid::new_v4();
    let grants = std::sync::Arc::new(TestGrants::new());
    let backend = std::sync::Arc::new(FakeBackend::responding(nack_agent(
        agent_id,
        std::sync::Arc::clone(&grants),
        "bad-signature:".to_owned(),
        false,
    )));
    let dial = MeshPtyDial::new(
        std::sync::Arc::clone(&backend) as std::sync::Arc<dyn TerminalDialBackend>,
        std::sync::Arc::clone(&grants) as std::sync::Arc<dyn DialGrantSource>,
    );
    let error = dial
        .dial(agent_id)
        .await
        .err()
        .expect("a NACK must refuse the dial");
    let message = error.to_string();
    assert!(message.contains("refused"), "refusal wording: {message}");
    assert!(
        message.contains("bad-signature"),
        "the named reason survives: {message}"
    );
    assert!(
        !message.contains("[redacted]"),
        "only a grant echo would be redacted; the reason here carries none: {message}"
    );
    assert!(
        !message.contains("not configured"),
        "a refusal is never the unconfigured default: {message}"
    );
    drain_sessions(&backend).await;
}

#[tokio::test]
async fn hello_nack_never_launders_the_grant_into_the_error() {
    let agent_id = Uuid::new_v4();
    let grants = std::sync::Arc::new(TestGrants::new());
    // The reason embeds a marker; the fake agent appends the presented
    // grant itself, so redaction has to remove it.
    let backend = std::sync::Arc::new(FakeBackend::responding(nack_agent(
        agent_id,
        std::sync::Arc::clone(&grants),
        "confused agent repeated the grant:".to_owned(),
        true,
    )));
    let dial = MeshPtyDial::new(
        std::sync::Arc::clone(&backend) as std::sync::Arc<dyn TerminalDialBackend>,
        std::sync::Arc::clone(&grants) as std::sync::Arc<dyn DialGrantSource>,
    );
    let error = dial.dial(agent_id).await.err().expect("refusal");
    assert!(
        error.to_string().contains("[redacted]"),
        "the echoed grant must be redacted: {error}"
    );
    drain_sessions(&backend).await;
}

/// Fake agent that accepts the duplex stream and never speaks.
fn silent_agent() -> impl FnOnce(DuplexStream) -> Pin<Box<dyn Future<Output = ()> + Send>> {
    move |stream: DuplexStream| {
        Box::pin(async move {
            let _held = stream;
            std::future::pending::<()>().await;
        })
    }
}

#[tokio::test(start_paused = true)]
async fn silent_agent_times_out_within_the_deadline() {
    let agent_id = Uuid::new_v4();
    let grants = std::sync::Arc::new(TestGrants::new());
    let backend = std::sync::Arc::new(FakeBackend::responding(silent_agent()));
    let dial = MeshPtyDial::new(
        std::sync::Arc::clone(&backend) as std::sync::Arc<dyn TerminalDialBackend>,
        std::sync::Arc::clone(&grants) as std::sync::Arc<dyn DialGrantSource>,
    )
    .with_handshake_timeout(Duration::from_millis(250));
    let error = dial
        .dial(agent_id)
        .await
        .err()
        .expect("a silent peer must not hang the dial");
    let message = error.to_string();
    assert!(message.contains("timed out"), "timeout wording: {message}");
}

/// A denial at mint time must refuse before any stream semantics matter,
/// and the refusal text must surface the mint reason.
struct DeniedGrants;

#[async_trait]
impl DialGrantSource for DeniedGrants {
    async fn grant_for(&self, _agent_id: Uuid) -> Result<DialTicket, DialMintError> {
        Err(DialMintError::forbidden(
            "Workspace connect permission is required (permission_not_found).",
        ))
    }
}

#[tokio::test]
async fn mint_denial_refuses_the_dial_with_its_reason() {
    // Authorization and minting happen before subscription/stream setup, so
    // a denied caller creates no coordinator tunnel and no dial credential.
    let backend = std::sync::Arc::new(FakeBackend::responding(|_stream| {
        Box::pin(async {}) as Pin<Box<dyn Future<Output = ()> + Send>>
    }));
    let dial = MeshPtyDial::new(
        std::sync::Arc::clone(&backend) as std::sync::Arc<dyn TerminalDialBackend>,
        std::sync::Arc::new(DeniedGrants) as std::sync::Arc<dyn DialGrantSource>,
    );
    let error = dial
        .dial(Uuid::new_v4())
        .await
        .err()
        .expect("a denied grant must refuse the dial");
    let message = error.to_string();
    assert!(message.contains("denied"), "refusal wording: {message}");
    assert!(
        message.contains("connect permission"),
        "the mint reason surfaces: {message}"
    );
    assert!(
        backend
            .presented_grants
            .lock()
            .expect("presented grant lock")
            .is_empty(),
        "a denied caller never reaches the backend"
    );
}

async fn dial_error_from_backend(error: DialError) -> PtyDialError {
    let dial = MeshPtyDial::new(
        std::sync::Arc::new(FakeBackend::failing(error)),
        std::sync::Arc::new(TestGrants::new()) as std::sync::Arc<dyn DialGrantSource>,
    );
    dial.dial(Uuid::new_v4())
        .await
        .err()
        .expect("a failing backend must refuse the dial")
}

#[tokio::test]
async fn backend_failures_keep_their_distinct_kinds() {
    let refused = dial_error_from_backend(DialError::refused(
        DialRejectCode::ConnectionRefused,
        "nothing listening",
    ))
    .await;
    let unavailable = dial_error_from_backend(DialError::unavailable("no route to agent")).await;
    let timeout = dial_error_from_backend(DialError::Timeout).await;
    let protocol = dial_error_from_backend(DialError::protocol("bad dial frame")).await;
    let closed = dial_error_from_backend(DialError::Closed).await;

    let refused_text = refused.to_string();
    let unavailable_text = unavailable.to_string();
    assert!(
        refused_text.contains("refused") && !refused_text.contains("unavailable"),
        "refusal names its kind: {refused_text}"
    );
    assert!(
        refused_text.contains("nothing listening"),
        "the refusal detail survives: {refused_text}"
    );
    assert!(
        unavailable_text.contains("unavailable") && !unavailable_text.contains("refused"),
        "unavailability names its kind: {unavailable_text}"
    );
    let timeout_text = timeout.to_string();
    let protocol_text = protocol.to_string();
    let closed_text = closed.to_string();
    assert!(
        timeout_text.contains("timed out"),
        "timeout kind: {timeout_text}"
    );
    assert!(
        protocol_text.contains("protocol"),
        "protocol kind: {protocol_text}"
    );
    assert!(closed_text.contains("closed"), "closed kind: {closed_text}");

    // A refusal or an unavailability is never reported as the unconfigured
    // transport default, and the two kinds never read alike.
    assert_ne!(refused, unavailable);
    assert_ne!(refused, PtyDialError::unavailable());
    assert_ne!(unavailable, PtyDialError::unavailable());
}

#[test]
fn frame_constants_match_the_documented_wire() {
    // Source of truth: the private `FRAME_*` constants and the wire table in
    // `crates/libredev-agent/src/mesh.rs`.
    assert_eq!(FRAME_HELLO, 0x01);
    assert_eq!(FRAME_HELLO_ACK, 0x02);
    assert_eq!(FRAME_HELLO_NACK, 0x03);
    assert_eq!(FRAME_INIT, 0x04);
    assert_eq!(FRAME_INPUT, 0x05);
    assert_eq!(FRAME_RESIZE, 0x06);
    assert_eq!(FRAME_CONTROL, 0x07);
    assert_eq!(FRAME_OUTPUT, 0x08);
    assert_eq!(MAX_FRAME_BYTES, 64 * 1024);

    // Encoding a HELLO with the adapter's constants must produce exactly the
    // documented `type:u8 | length:u32be | payload` layout.
    let payload = serde_json::to_vec(&HelloDial {
        agent_id: Uuid::nil(),
        subject: Uuid::nil(),
        jwt: "a.b.c".to_owned(),
    })
    .expect("hello encodes");
    let hello = encode_frame(FRAME_HELLO, &payload).expect("hello encodes");
    let mut want = vec![0x01_u8];
    want.extend_from_slice(
        &u32::try_from(payload.len())
            .expect("hello fits u32")
            .to_be_bytes(),
    );
    want.extend_from_slice(&payload);
    assert_eq!(
        hello, want,
        "frame layout is type:u8 | length:u32be | payload"
    );

    assert!(
        encode_frame(FRAME_INPUT, &vec![0_u8; MAX_FRAME_BYTES + 1]).is_err(),
        "payloads are capped at the shared 64 KiB frame limit"
    );
}

/// Fake agent that reaches `Ready` and then hangs up without an exit frame.
fn ready_then_hang_up(
    agent_id: Uuid,
    session: Uuid,
    grants: std::sync::Arc<TestGrants>,
) -> impl FnOnce(DuplexStream) -> Pin<Box<dyn Future<Output = ()> + Send>> {
    move |mut stream: DuplexStream| {
        Box::pin(async move {
            let (kind, payload) = read_wire_frame(&mut stream).await;
            assert_eq!(kind, FRAME_HELLO);
            expect_valid_hello(&payload, agent_id, &grants);
            write_wire_frame(&mut stream, FRAME_HELLO_ACK, br#"{"ok":true}"#).await;
            let (kind, _payload) = read_wire_frame(&mut stream).await;
            assert_eq!(kind, FRAME_INIT);
            let ready =
                serde_json::to_vec(&TerminalControl::Ready { session }).expect("ready json");
            write_wire_frame(&mut stream, FRAME_CONTROL, &ready).await;
            drop(stream);
        })
    }
}

#[tokio::test]
async fn peer_close_after_ready_surfaces_an_exit_without_a_code() {
    let agent_id = Uuid::new_v4();
    let session = Uuid::new_v4();
    let grants = std::sync::Arc::new(TestGrants::new());
    let backend = std::sync::Arc::new(FakeBackend::responding(ready_then_hang_up(
        agent_id,
        session,
        std::sync::Arc::clone(&grants),
    )));
    let dial = MeshPtyDial::new(
        std::sync::Arc::clone(&backend) as std::sync::Arc<dyn TerminalDialBackend>,
        std::sync::Arc::clone(&grants) as std::sync::Arc<dyn DialGrantSource>,
    );
    let mut connection = dial.dial(agent_id).await.expect("dial succeeds");
    connection
        .commands
        .send(PtyCommand::Init(
            encode_terminal_init(&TerminalInit::new(session, 80, 24)).expect("init encodes"),
        ))
        .await
        .expect("init queued");
    assert_eq!(
        next_event(&mut connection).await,
        Some(PtyEvent::Ready { session })
    );
    assert_eq!(
        next_event(&mut connection).await,
        Some(PtyEvent::Exit { code: None }),
        "a peer hang-up after Ready surfaces as an exit with no code"
    );
    assert_eq!(
        next_event(&mut connection).await,
        None,
        "events close after the synthesized exit so the pump drains"
    );
    drain_sessions(&backend).await;
}

// --- Mount-chain proof: the boot mesh mount over the real substrate ------
//
// Everything above injects a fake `TerminalDialBackend`. The mesh-enabled
// boot path instead mounts `MeshPtyDial::from_dialer` over a real
// `Dialer` + `DialGateway` on a real `Coordinator` (see
// `libredev_server::mesh::build_mesh_dial_side`). The test below rebuilds
// exactly that chain in-process, so the swap is proven, not asserted.

/// Destination behaviour per spec 08: acknowledge subscribed sources with
/// `READY_FOR_HANDSHAKE`, exactly as the agent's mesh attach does.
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
                    .send_request(&pb::CoordRequest {
                        msg: Some(pb::coord_request::Msg::ReadyForHandshake(
                            source.as_bytes().to_vec(),
                        )),
                    })
                    .await;
            }
        }
    });
}

/// Agent-side terminal responder spoken over an accepted [`MeshStream`]:
/// verify the grant in HELLO, ack, run INIT/Ready/echo/Exit like the real
/// agent's terminal host.
struct ScriptedTerminalHost {
    agent_id: Uuid,
    session: Uuid,
    grants: std::sync::Arc<TestGrants>,
}

#[async_trait]
impl DialHandler for ScriptedTerminalHost {
    fn handles(&self, service: &str) -> bool {
        service == TERMINAL_SERVICE
    }

    async fn handle(&self, dial: IncomingDial) -> Result<(), DialError> {
        let IncomingDial { mut stream, .. } = dial;
        let (kind, payload) = read_wire_frame(&mut stream).await;
        assert_eq!(kind, FRAME_HELLO, "the mesh mount greets with HELLO");
        expect_valid_hello(&payload, self.agent_id, &self.grants);
        write_wire_frame(&mut stream, FRAME_HELLO_ACK, br#"{"ok":true}"#).await;
        let (kind, payload) = read_wire_frame(&mut stream).await;
        assert_eq!(kind, FRAME_INIT);
        let decoded: TerminalInit =
            serde_json::from_slice(&payload).expect("INIT carries the TerminalInit JSON");
        assert_eq!(decoded, TerminalInit::new(self.session, 80, 24));
        let ready = serde_json::to_vec(&TerminalControl::Ready {
            session: self.session,
        })
        .expect("json");
        write_wire_frame(&mut stream, FRAME_CONTROL, &ready).await;
        let (kind, payload) = read_wire_frame(&mut stream).await;
        assert_eq!(kind, FRAME_INPUT);
        write_wire_frame(&mut stream, FRAME_OUTPUT, &payload).await;
        let exit = serde_json::to_vec(&TerminalControl::Exit { code: Some(0) }).expect("json");
        write_wire_frame(&mut stream, FRAME_CONTROL, &exit).await;
        let mut scratch = [0_u8; 64];
        loop {
            match stream.read(&mut scratch).await {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
        }
        Ok(())
    }
}

#[tokio::test]
async fn mesh_mount_dials_through_the_real_gateway_and_connector() {
    let coordinator = Coordinator::with_policy(InMemoryStore::new(), AllowAllPolicy);

    // The agent's mesh node: a registered destination that acknowledges
    // subscriptions and answers accepted terminal dials.
    let agent_node = Node::generate().expect("agent identity");
    let agent_id = agent_node.node_id();
    let agent_handle = coordinator
        .try_connect_for(agent_id)
        .expect("agent coordinate connection");
    agent_handle
        .hello(&agent_node, None, 0, true)
        .await
        .expect("agent hello");
    spawn_ack_agent(agent_handle);
    let session = Uuid::new_v4();
    let grants = std::sync::Arc::new(TestGrants::new());
    let mesh = InProcessMesh::new();
    let listener = mesh.register(agent_id).expect("register terminal endpoint");
    let host = std::sync::Arc::new(
        DialHost::new(
            agent_id,
            std::sync::Arc::new(ScriptedTerminalHost {
                agent_id,
                session,
                grants: std::sync::Arc::clone(&grants),
            }) as std::sync::Arc<dyn DialHandler>,
        )
        .with_authorizer(std::sync::Arc::new(AllowAllDials)),
    );
    let _serve = host
        .clone()
        .spawn(std::sync::Arc::new(listener) as std::sync::Arc<dyn StreamListener>);

    // The server's dial side, same construction as `build_mesh_dial_side`:
    // hello (destination = false), gateway, dialer, `MeshPtyDial`.
    let server_node = Node::generate().expect("server identity");
    let server_handle = coordinator
        .try_connect_for(server_node.node_id())
        .expect("server coordinate connection");
    server_handle
        .hello(&server_node, None, 0, false)
        .await
        .expect("server hello");
    let gateway = DialGateway::new(coordinator.clone(), server_handle).expect("dial gateway");
    let _pump = std::sync::Arc::new(gateway.clone()).spawn();
    let dialer = Dialer::new(gateway, std::sync::Arc::new(mesh));
    let dial = MeshPtyDial::from_dialer(dialer, grants as std::sync::Arc<dyn DialGrantSource>);

    let mut connection = dial
        .dial(agent_id)
        .await
        .expect("the real gateway + connector chain completes the terminal handshake");
    connection
        .commands
        .send(PtyCommand::Init(
            encode_terminal_init(&TerminalInit::new(session, 80, 24)).expect("init encodes"),
        ))
        .await
        .expect("init queued");
    assert_eq!(
        next_event(&mut connection).await,
        Some(PtyEvent::Ready { session }),
        "Ready arrives over the mesh stream"
    );
    connection
        .commands
        .send(PtyCommand::Input(b"echo over mesh\n".to_vec()))
        .await
        .expect("input queued");
    assert_eq!(
        next_event(&mut connection).await,
        Some(PtyEvent::Output(b"echo over mesh\n".to_vec())),
        "the echo rode the coordinator-authorized mesh stream end to end"
    );
    assert_eq!(
        next_event(&mut connection).await,
        Some(PtyEvent::Exit { code: Some(0) }),
        "the scripted exit closes the session"
    );
    drop(connection);
}
