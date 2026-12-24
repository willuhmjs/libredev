//! Terminal leg: the spec 37 (Amendment) dial wire contract proved in
//! process, plus the end-to-end echo over the booted cluster.
//!
//! What this file proves:
//!
//! - The server's real dialer (`libredev_server::terminal_mesh::MeshPtyDial`)
//!   opens every agent stream with a HELLO whose payload is the amended
//!   `{"agent_id", "jwt"}` shape (strict `deny_unknown_fields` decoding),
//!   and the grant verifies exactly as an agent verifies it against the
//!   published JWKS: `aud == "libredev-terminal-dial"`, `sub == agent_id`,
//!   pinned `iss`, pinned nonce, lifetime within the 10-second cap.
//! - `verify_dial_jwt` maps every forgery the amendment names onto the
//!   exact `HELLO_NACK` machine tokens (`malformed`, `bad-signature`,
//!   `unknown-key`, `expired`, `not-yet-valid`, `bad-issuer`,
//!   `bad-subject`, `bad-nonce`), `JtiSet` enforces the `replayed` gate,
//!   and the full error vocabulary (including `bad-audience`, which only a
//!   non-conforming dialer could ever produce) carries the machine token
//!   at the start of its `Display` text.
//! - A NACK from the agent side refuses `MeshPtyDial::dial` with the
//!   machine token visible in the refusal text.
//! - The full spec 23 section 4 echo over the mounted HTTP surface: with
//!   the seeded agent joined as a real mesh destination
//!   ([`super::agent::AgentMeshNode`]), `POST /api/v1/agents/{id}/terminal/ticket`
//!   mints a ticket and `GET /api/v1/agents/{id}/terminal?ticket=...&shell=%2Fbin%2Fsh`
//!   upgrades to the WebSocket, dials through the server's mesh node to the
//!   agent node, and the `echo libredev-$((6*7))` round trip returns
//!   `libredev-42` with the pinned exit close code.

use std::{future::Future, pin::Pin, sync::Arc, time::Duration};

use async_trait::async_trait;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::Utc;
use futures_util::{SinkExt as _, StreamExt as _};
use libredev_agent_api::TerminalControl;
use libredev_mesh::dial::{ByteStream, DialError, MeshStream, TERMINAL_SERVICE};
use libredev_mesh_proto::dial::{
    AUDIENCE, DIAL_TTL_MAX, DialExpectations, DialJwtError, DialScope, DialSigningKey, HelloDial,
    JtiSet, verify_dial_jwt,
};
use libredev_server::terminal::{PtyDial, TerminalTicketResponse};
use libredev_server::terminal_mesh::{
    DialGrantSource, DialMintError, DialTicket, FRAME_HELLO, FRAME_HELLO_ACK, FRAME_HELLO_NACK,
    MeshPtyDial, TerminalDialBackend, encode_frame,
};
use serde_json::json;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, DuplexStream},
    task::JoinHandle,
};
use tokio_tungstenite::{
    MaybeTlsStream, WebSocketStream,
    tungstenite::{Message, client::IntoClientRequest},
};
use uuid::Uuid;

use super::{HarnessError, HarnessResult, agent::AgentSeed, cluster::TestCluster};

/// Issuer the harness mints under (the amendment pins `iss` to the
/// deployment's canonical access URL; the fixture pins its own).
const ISSUER: &str = "https://golden-dial.test";
/// The coordination session nonce this fixture always expects.
const NONCE: &str = "golden-nonce";
/// Upper bound for each wire round-trip and responder join.
const WIRE_TIMEOUT: Duration = Duration::from_secs(10);

fn test_subject() -> Uuid {
    Uuid::parse_str("bf6e8f0c-0000-4000-8000-000000000001").expect("test subject")
}

fn test_workspace() -> Uuid {
    Uuid::parse_str("bf6e8f0c-0000-4000-8000-000000000002").expect("test workspace")
}

/// POSTs a terminal ticket request as the cluster admin and reports the
/// status without asserting a verdict (the current answer is the default
/// authorizer's denial; see [`leg_terminal_echo`]).
pub async fn terminal_ticket_status(
    cluster: &TestCluster,
    seed: &AgentSeed,
) -> HarnessResult<reqwest::StatusCode> {
    let response = cluster
        .http
        .post(format!(
            "{}/api/v1/agents/{}/terminal/ticket",
            cluster.base_url, seed.agent_id
        ))
        .bearer_auth(&cluster.admin_token)
        .send()
        .await?;
    Ok(response.status())
}

/// Mints a real terminal ticket through the mounted endpoint (the boot
/// chain: `RbacTerminalAuthorizer` workspace `connect` over the projected
/// agent row, then the one-time ticket store).
async fn mint_terminal_ticket(
    cluster: &TestCluster,
    seed: &AgentSeed,
) -> HarnessResult<TerminalTicketResponse> {
    let response = cluster
        .http
        .post(format!(
            "{}/api/v1/agents/{}/terminal/ticket",
            cluster.base_url, seed.agent_id
        ))
        .bearer_auth(&cluster.admin_token)
        .send()
        .await?;
    let status = response.status();
    let body: serde_json::Value = response.json().await.unwrap_or_default();
    if status != reqwest::StatusCode::OK {
        return Err(HarnessError::Other(format!(
            "POST /api/v1/agents/{}/terminal/ticket answered {status}: {body}; the boot \
             chain is mounted, so this is mint-side RBAC (admin workspace connect) or the \
             ticket store refusing, not a missing mount",
            seed.agent_id
        )));
    }
    serde_json::from_value(body).map_err(|error| HarnessError::Other(format!("ticket: {error}")))
}

/// The terminal leg body (called from `tests/golden_path.rs`): the full
/// spec-23 section 4 echo, unweakened. Seeds the agent and proves its auth
/// chain (which also satisfies the grant minter's liveness rule), joins it
/// to the mesh as a real destination node, mints a ticket over the mounted
/// HTTP surface, and drives the WebSocket end to end: `shell=/bin/sh` is
/// forced through the query parameters, the browser-side INPUT is
/// `echo libredev-$((6*7))\n`, and the leg requires `libredev-42` in the
/// OUTPUT frames plus the pinned exit control and close code. The
/// server-side chain (ticket, RBAC, grant mint, mesh dial routing, stream
/// relay) is entirely production code; only the destination PTY is the
/// scripted [`super::agent::AgentMeshNode`] (the real agent binary joining
/// the mesh stays the compose-only posture).
pub async fn leg_terminal_echo() -> HarnessResult<()> {
    let cluster = super::cluster::start_cluster("golden_terminal").await?;
    let result: HarnessResult<()> = async {
        let seed =
            super::agent::seed_agent(cluster.pool(), cluster.state.agents.keyring.as_ref()).await?;

        // Real mount proof: the terminal routes answer the admin session.
        // A fallback 404 means the router stopped merging terminal_routes.
        let status = terminal_ticket_status(&cluster, &seed).await?;
        if status == reqwest::StatusCode::NOT_FOUND {
            return Err(HarnessError::Other(
                "BOOT regression: POST /api/v1/agents/{id}/terminal/ticket answers \
                 the fallback 404; router.rs must keep merging terminal_routes()"
                    .to_owned(),
            ));
        }

        // The agent must have touched the server before any dial: the
        // grant minter refuses agents that never connected (liveness).
        super::agent::assert_agent_auth_chain(&cluster, &seed).await?;

        let session = Uuid::new_v4();
        let node = super::agent::AgentMeshNode::spawn(&cluster, &seed, session).await?;

        let issued = mint_terminal_ticket(&cluster, &seed).await?;
        let url = format!(
            "ws{}/api/v1/agents/{}/terminal?session={}&cols=80&rows=24&shell=%2Fbin%2Fsh&ticket={}",
            cluster.base_url.trim_start_matches("http"),
            seed.agent_id,
            session,
            issued.ticket
        );
        let (mut socket, _) = tokio::time::timeout(
            WIRE_TIMEOUT,
            tokio_tungstenite::connect_async(
                url.as_str()
                    .into_client_request()
                    .expect("terminal WebSocket request"),
            ),
        )
        .await
        .map_err(|_| HarnessError::Other("terminal WebSocket connect timed out".to_owned()))?
        .map_err(|error| {
            HarnessError::Other(format!("terminal WebSocket connect failed: {error}"))
        })?;

        let control = expect_control(next_ws_message(&mut socket).await);
        assert_eq!(
            control,
            TerminalControl::Ready { session },
            "the destination reports the session Ready first"
        );

        socket
            .send(Message::Binary(super::agent::ECHO_INPUT.to_vec().into()))
            .await
            .expect("send input");
        let output = expect_binary(next_ws_message(&mut socket).await);
        assert!(
            output.len() >= super::agent::ECHO_OUTPUT.len()
                && output
                    .windows(super::agent::ECHO_OUTPUT.len())
                    .any(|window| window == super::agent::ECHO_OUTPUT),
            "OUTPUT carries the evaluated echo: {output:?}"
        );

        let control = expect_control(next_ws_message(&mut socket).await);
        assert_eq!(
            control,
            TerminalControl::Exit { code: Some(0) },
            "the destination exits with code 0"
        );
        let Message::Close(Some(frame)) = next_ws_message(&mut socket).await else {
            return Err(HarnessError::Other(
                "expected the exit close frame".to_owned(),
            ));
        };
        assert_eq!(
            u16::from(frame.code),
            4000,
            "pinned terminal exit close code"
        );
        assert_eq!(frame.reason, "0");
        drop(socket);

        node.drain_host_sessions().await;
        node.shutdown().await;
        Ok(())
    }
    .await;
    cluster.stop().await?;
    result
}

type ClientSocket = WebSocketStream<MaybeTlsStream<tokio::net::TcpStream>>;

async fn next_ws_message(socket: &mut ClientSocket) -> Message {
    tokio::time::timeout(WIRE_TIMEOUT, socket.next())
        .await
        .expect("WebSocket message timeout")
        .expect("WebSocket stream ended before the expected message")
        .expect("WebSocket message")
}

fn expect_control(message: Message) -> TerminalControl {
    let Message::Text(text) = message else {
        panic!("expected a text control frame, got {message:?}");
    };
    serde_json::from_str(&text).expect("decode terminal control")
}

fn expect_binary(message: Message) -> Vec<u8> {
    let Message::Binary(bytes) = message else {
        panic!("expected a binary OUTPUT frame, got {message:?}");
    };
    bytes.to_vec()
}

type Responder = Box<dyn FnOnce(DuplexStream) -> Pin<Box<dyn Future<Output = ()> + Send>> + Send>;

/// Grants minted with a fresh ephemeral key, mirroring the production
/// `terminal_auth::DialMinter` construction (which the boot wave wires).
struct HarnessGrants {
    key: DialSigningKey,
}

impl HarnessGrants {
    fn new() -> Self {
        Self {
            key: DialSigningKey::generate(),
        }
    }
}

#[async_trait]
impl DialGrantSource for HarnessGrants {
    async fn grant_for(&self, agent_id: Uuid) -> Result<DialTicket, DialMintError> {
        let now = Utc::now();
        let jwt = self
            .key
            .sign_dial(
                ISSUER,
                test_subject(),
                DialScope::terminal(agent_id, test_workspace()),
                NONCE,
                Uuid::new_v4(),
                now,
                DIAL_TTL_MAX,
            )
            .map_err(|error| DialMintError::internal(error.to_string()))?;
        Ok(DialTicket {
            jwt,
            subject: test_subject(),
            expires_at: now + DIAL_TTL_MAX,
        })
    }
}

/// Backend that hands the adapter a duplex pipe with a scripted agent side,
/// the same in-process shape `tests/terminal_mesh.rs` pins.
struct TestBackend {
    responder: std::sync::Mutex<Option<Responder>>,
    sessions: std::sync::Mutex<Vec<JoinHandle<()>>>,
}

impl TestBackend {
    fn responding(
        responder: impl FnOnce(DuplexStream) -> Pin<Box<dyn Future<Output = ()> + Send>>
        + Send
        + 'static,
    ) -> Self {
        Self {
            responder: std::sync::Mutex::new(Some(Box::new(responder))),
            sessions: std::sync::Mutex::new(Vec::new()),
        }
    }

    /// Joining the scripted agent surfaces any wire assertion it tripped.
    async fn drain_sessions(&self) {
        let sessions = std::mem::take(&mut *self.sessions.lock().expect("backend lock"));
        for session in sessions {
            tokio::time::timeout(WIRE_TIMEOUT, session)
                .await
                .expect("scripted agent finishes within the deadline")
                .expect("scripted agent spoke the protocol without tripping an assert");
        }
    }
}

#[async_trait]
impl TerminalDialBackend for TestBackend {
    async fn dial_terminal(&self, agent_id: Uuid) -> Result<MeshStream, DialError> {
        let (client, agent_side) = tokio::io::duplex(64 * 1024);
        if let Some(responder) = self.responder.lock().expect("backend lock").take() {
            let handle = tokio::spawn(responder(agent_side));
            self.sessions.lock().expect("backend lock").push(handle);
        }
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
        assert!(!grant.is_empty(), "test backend receives the outer grant");
        // The scripted agent independently verifies the same grant in HELLO.
        self.dial_terminal(agent_id).await
    }
}

/// Reads one `type:u8 | length:u32be | payload` frame independently of the
/// adapter's codec, so a shared bug cannot pass.
async fn read_wire_frame(stream: &mut DuplexStream) -> (u8, Vec<u8>) {
    let kind = stream.read_u8().await.expect("frame type byte");
    let length = stream.read_u32().await.expect("frame length");
    let mut payload = vec![0_u8; usize::try_from(length).expect("length fits usize")];
    stream
        .read_exact(&mut payload)
        .await
        .expect("frame payload");
    (kind, payload)
}

async fn write_wire_frame(stream: &mut DuplexStream, kind: u8, payload: &[u8]) {
    stream.write_u8(kind).await.expect("frame type");
    stream
        .write_u32(u32::try_from(payload.len()).expect("payload fits u32"))
        .await
        .expect("frame length");
    stream.write_all(payload).await.expect("frame payload");
    stream.flush().await.expect("frame flush");
}

/// Waits for the adapter to hang up (used after ACK/NACK so the scripted
/// agent never outlives the dial).
async fn drain_to_eof(stream: &mut DuplexStream) {
    let mut scratch = [0_u8; 64];
    loop {
        match stream.read(&mut scratch).await {
            Ok(0) | Err(_) => break,
            Ok(_) => {}
        }
    }
}

#[cfg(test)]
mod wire {
    use super::*;

    /// The amended HELLO the server's real dialer presents must verify the
    /// way the amendment says an agent verifies it: strict payload, full
    /// grant check against the published JWKS, pinned claims.
    #[tokio::test]
    async fn dialer_hellos_carry_a_folded_grant_the_agent_side_verifies() {
        let agent_id = Uuid::new_v4();
        let grants = Arc::new(HarnessGrants::new());
        let agent_grants = Arc::clone(&grants);
        let backend = Arc::new(TestBackend::responding(move |mut stream| {
            Box::pin(async move {
                let (kind, payload) = read_wire_frame(&mut stream).await;
                assert_eq!(kind, FRAME_HELLO, "the adapter greets with HELLO");
                let hello: HelloDial = serde_json::from_slice(&payload)
                    .expect("HELLO carries the amended strict {agent_id, jwt} payload");
                assert_eq!(hello.agent_id, agent_id, "HELLO names the dial target");
                assert_eq!(hello.subject, test_subject(), "HELLO names the user");
                let claims = verify_dial_jwt(
                    &hello.jwt,
                    &agent_grants.key.jwks(),
                    &DialExpectations {
                        issuer: Some(ISSUER.to_owned()),
                        subject: test_subject(),
                        scope: DialScope::terminal(agent_id, test_workspace()),
                        nonce: Some(NONCE.to_owned()),
                    },
                    Utc::now(),
                )
                .expect("the folded grant verifies against the published keys");
                assert_eq!(claims.aud, AUDIENCE, "audience is the dial audience");
                assert_eq!(claims.sub, test_subject(), "the grant is bound to the user");
                assert_eq!(
                    claims.scope.agent_id, agent_id,
                    "the grant is bound to the agent"
                );
                assert_eq!(claims.scope.workspace_id, test_workspace());
                assert_eq!(claims.iss, ISSUER, "issuer is the canonical access URL");
                let ttl = claims.exp - claims.iat;
                assert!(
                    ttl > 0 && ttl <= DIAL_TTL_MAX.num_seconds(),
                    "one-time TTL: {ttl}"
                );
                write_wire_frame(&mut stream, FRAME_HELLO_ACK, br#"{"ok":true}"#).await;
                drain_to_eof(&mut stream).await;
            })
        }));
        let dial = MeshPtyDial::new(
            Arc::clone(&backend) as Arc<dyn TerminalDialBackend>,
            Arc::clone(&grants) as Arc<dyn DialGrantSource>,
        );
        let connection = tokio::time::timeout(WIRE_TIMEOUT, dial.dial(agent_id))
            .await
            .expect("dial finishes within the deadline")
            .expect("an agent that accepts the folded hello completes the handshake");
        drop(connection);
        backend.drain_sessions().await;
    }

    /// The amendment's strict decoding: the legacy `{"token"}` hello and
    /// any extra field are refused, and the HELLO frame keeps the pinned
    /// `type:u8 | length:u32be | payload` envelope.
    #[test]
    fn hello_payload_decoding_is_strict_about_the_amended_shape() {
        assert!(
            serde_json::from_str::<HelloDial>(r#"{"token":"ldv_ag_x_y"}"#).is_err(),
            "the pre-amendment credential hello must not decode"
        );
        let extra = format!(
            "{{\"agent_id\":\"{}\",\"subject\":\"{}\",\"jwt\":\"a.b.c\",\"token\":\"legacy\"}}",
            Uuid::new_v4(),
            test_subject()
        );
        assert!(
            serde_json::from_str::<HelloDial>(&extra).is_err(),
            "deny_unknown_fields refuses mixed shapes"
        );
        let payload = serde_json::to_vec(&HelloDial {
            agent_id: Uuid::nil(),
            subject: Uuid::nil(),
            jwt: "a.b.c".to_owned(),
        })
        .expect("the amended shape encodes");
        let frame = encode_frame(FRAME_HELLO, &payload).expect("frame encodes");
        assert_eq!(frame[0], FRAME_HELLO);
        assert_eq!(
            &frame[1..5],
            &u32::try_from(payload.len()).unwrap().to_be_bytes()
        );
        assert_eq!(&frame[5..], payload.as_slice());
    }

    /// Every `HELLO_NACK` reason the amendment requires as a machine token
    /// is the leading token of the matching `DialJwtError` display text,
    /// so the agent-side verifier NACKs with exactly this vocabulary.
    #[test]
    fn nack_reason_vocabulary_is_the_amendment_machine_tokens() {
        let cases: [(DialJwtError, &str); 14] = [
            (DialJwtError::Malformed("x"), "malformed"),
            (DialJwtError::BadSignature, "bad-signature"),
            (DialJwtError::UnknownKey("kid".to_owned()), "unknown-key"),
            (DialJwtError::Expired, "expired"),
            (DialJwtError::NotValidYet, "not-yet-valid"),
            (
                DialJwtError::BadAudience("other".to_owned()),
                "bad-audience",
            ),
            (DialJwtError::BadIssuer, "bad-issuer"),
            (DialJwtError::BadSubject, "bad-subject"),
            (DialJwtError::BadAgent, "bad-agent"),
            (DialJwtError::BadWorkspace, "bad-workspace"),
            (DialJwtError::BadService("other".to_owned()), "bad-service"),
            (DialJwtError::BadPort, "bad-port"),
            (DialJwtError::BadNonce, "bad-nonce"),
            (DialJwtError::Replayed, "replayed"),
        ];
        for (error, token) in cases {
            let text = error.to_string();
            assert!(
                text.starts_with(token),
                "reason text {text:?} must lead with the machine token {token:?}"
            );
        }
    }

    /// Forgeries the harness can actually mint in process, verified against
    /// the agent-side verifier path: each lands on its exact machine token.
    /// (`bad-audience` is the one token no conforming minter can produce,
    /// since `sign_dial` pins `aud`; the vocabulary test above covers its
    /// NACK text.)
    #[test]
    fn verify_dial_jwt_reports_each_forgeries_machine_token() {
        let key = DialSigningKey::generate();
        let foreign = DialSigningKey::generate();
        let agent_id = Uuid::new_v4();
        let jwks = key.jwks();
        let now = Utc::now();
        let expectations = DialExpectations {
            issuer: Some(ISSUER.to_owned()),
            subject: test_subject(),
            scope: DialScope::terminal(agent_id, test_workspace()),
            nonce: Some(NONCE.to_owned()),
        };
        let mint = |key: &DialSigningKey, at: chrono::DateTime<Utc>, agent: Uuid| {
            key.sign_dial(
                ISSUER,
                test_subject(),
                DialScope::terminal(agent, test_workspace()),
                NONCE,
                Uuid::new_v4(),
                at,
                DIAL_TTL_MAX,
            )
            .expect("grant mints")
        };

        let valid = mint(&key, now, agent_id);
        assert!(verify_dial_jwt(&valid, &jwks, &expectations, now).is_ok());

        // alg-none header (downgrade attempt): refused before any crypto.
        let mut segments = valid.splitn(3, '.');
        let header_seg = segments.next().expect("header segment");
        let claims_seg = segments.next().expect("claims segment");
        let sig_seg = segments.next().expect("signature segment");
        let none_header = URL_SAFE_NO_PAD.encode(
            serde_json::to_vec(&json!({"alg": "none", "typ": "JWT", "kid": key.kid()}))
                .expect("header json"),
        );
        let downgrade = format!("{none_header}.{claims_seg}.{sig_seg}");
        assert!(matches!(
            verify_dial_jwt(&downgrade, &jwks, &expectations, now),
            Err(DialJwtError::Malformed(_))
        ));

        // Tampered signature over a correctly signed grant. Flip the FIRST
        // signature character: the last one carries padding bits whose strict
        // decoding would report Malformed instead of reaching the signature.
        let mut sig_chars: Vec<char> = sig_seg.chars().collect();
        let first = sig_chars.first().copied().expect("non-empty signature");
        sig_chars[0] = if first == 'A' { 'B' } else { 'A' };
        let tampered_sig: String = sig_chars.into_iter().collect();
        let tampered = format!("{header_seg}.{claims_seg}.{tampered_sig}");
        assert_eq!(
            verify_dial_jwt(&tampered, &jwks, &expectations, now).err(),
            Some(DialJwtError::BadSignature)
        );

        // Signed by a key nobody published.
        assert!(matches!(
            verify_dial_jwt(&mint(&foreign, now, agent_id), &jwks, &expectations, now),
            Err(DialJwtError::UnknownKey(_))
        ));

        // Time-window violations (beyond the 60s skew budget).
        let past = now - chrono::Duration::hours(1);
        let future = now + chrono::Duration::hours(1);
        assert_eq!(
            verify_dial_jwt(&mint(&key, past, agent_id), &jwks, &expectations, now).err(),
            Some(DialJwtError::Expired)
        );
        assert_eq!(
            verify_dial_jwt(&mint(&key, future, agent_id), &jwks, &expectations, now).err(),
            Some(DialJwtError::NotValidYet)
        );

        // Claim-pin mismatches against a correctly signed grant.
        let wrong_issuer = DialExpectations {
            issuer: Some("https://elsewhere.test".to_owned()),
            ..expectations.clone()
        };
        assert_eq!(
            verify_dial_jwt(&valid, &jwks, &wrong_issuer, now).err(),
            Some(DialJwtError::BadIssuer)
        );
        let wrong_subject = DialExpectations {
            subject: Uuid::new_v4(),
            ..expectations.clone()
        };
        assert_eq!(
            verify_dial_jwt(&valid, &jwks, &wrong_subject, now).err(),
            Some(DialJwtError::BadSubject)
        );
        let wrong_nonce = DialExpectations {
            nonce: Some("other-nonce".to_owned()),
            ..expectations
        };
        assert_eq!(
            verify_dial_jwt(&valid, &jwks, &wrong_nonce, now).err(),
            Some(DialJwtError::BadNonce)
        );
    }

    /// The `replayed` token's gate: `JtiSet` accepts a grant id exactly
    /// once, which is what turns a re-presented HELLO into a `replayed`
    /// NACK on the agent side.
    #[test]
    fn jti_set_enforces_the_replayed_gate() {
        let seen = JtiSet::new(8);
        let jti = Uuid::new_v4().as_hyphenated().to_string();
        assert!(seen.accept(&jti), "first presentation is accepted");
        assert!(
            !seen.accept(&jti),
            "a re-presentation is the `replayed` case"
        );
    }

    /// A scripted agent `NACKing` with the exact `expired` reason text makes
    /// the machine token surface in the dialer's refusal, and the refusal
    /// is never the "not configured" default.
    #[tokio::test]
    async fn agent_nack_surfaces_its_machine_token_in_the_refusal() {
        let agent_id = Uuid::new_v4();
        let grants = Arc::new(HarnessGrants::new());
        let reason = DialJwtError::Expired.to_string();
        let backend = Arc::new(TestBackend::responding(move |mut stream| {
            let reason = reason.clone();
            Box::pin(async move {
                let (kind, _payload) = read_wire_frame(&mut stream).await;
                assert_eq!(kind, FRAME_HELLO);
                write_wire_frame(
                    &mut stream,
                    FRAME_HELLO_NACK,
                    json!({ "ok": false, "reason": reason })
                        .to_string()
                        .as_bytes(),
                )
                .await;
            })
        }));
        let dial = MeshPtyDial::new(
            Arc::clone(&backend) as Arc<dyn TerminalDialBackend>,
            Arc::clone(&grants) as Arc<dyn DialGrantSource>,
        );
        let error = tokio::time::timeout(WIRE_TIMEOUT, dial.dial(agent_id))
            .await
            .expect("dial resolves within the deadline")
            .err()
            .expect("a NACK must refuse the dial");
        let message = error.to_string();
        assert!(
            message.contains("expired"),
            "machine token surfaces: {message}"
        );
        assert!(
            !message.contains("not configured"),
            "a refusal is never the unconfigured default: {message}"
        );
        backend.drain_sessions().await;
    }
}
