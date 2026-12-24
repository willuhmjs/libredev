//! End-to-end scoped app/SSH/TCP dial authorization through the real server
//! minter, mesh gateway, dial request codec, and accepting host.

use async_trait::async_trait;
use libredev_mesh::{
    Coordinator, DialGateway, Dialer, InMemoryStore, InProcessMesh, Node,
    coordinator::{AllowAllPolicy, ConnectionHandle},
    dial::{
        DialAuthorizer, DialError, DialHandler, DialHost, DialRejectCode, DialRequest,
        IncomingDial, MeshStream, StreamListener,
    },
    protocol as pb,
};
use libredev_mesh_proto::dial::{
    APP_DIAL_SERVICE, DIAL_TTL_MAX, DialExpectations, DialScope, DialSigningKey, JtiSet, Jwks,
    TCP_DIAL_SERVICE, decode_claims_unverified, verify_dial_jwt,
};
use libredev_server::{
    ApiError,
    apps::{AppDialBackend, MeshAppDialBackend},
    authn::store::{AuthMethod, Role, UserRecord, UserStatus},
    authorization::Authz,
    terminal_auth::{AgentDialFacts, DialAgentStore, DialAuthorizer as MintAuthorizer, DialMinter},
};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicUsize, Ordering},
};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use uuid::Uuid;

const WAIT: Duration = Duration::from_secs(5);

#[derive(Debug)]
struct Store {
    agent_id: Uuid,
    facts: AgentDialFacts,
}

#[async_trait]
impl DialAgentStore for Store {
    async fn dial_facts(&self, agent_id: Uuid) -> Result<Option<AgentDialFacts>, ApiError> {
        Ok((agent_id == self.agent_id).then_some(self.facts))
    }
}

struct HostAuthorizer {
    workspace_id: Uuid,
    jwks: Jwks,
    jtis: JtiSet,
    accepted_grants: Mutex<Vec<String>>,
}

#[async_trait]
impl DialAuthorizer for HostAuthorizer {
    async fn authorize_request(&self, request: &DialRequest) -> Result<(), DialError> {
        let deny = |error: String| DialError::refused(DialRejectCode::NotPermitted, error);
        let jwt = request
            .grant
            .as_deref()
            .ok_or_else(|| deny("missing scoped grant".to_owned()))?;
        let scope =
            DialScope::for_service(request.destination, self.workspace_id, &request.service)
                .map_err(|error| deny(error.to_string()))?;
        let claims = verify_dial_jwt(
            jwt,
            &self.jwks,
            &DialExpectations::new(request.subject, scope),
            chrono::Utc::now(),
        )
        .map_err(|error| deny(error.to_string()))?;
        if !self.jtis.accept(&claims.jti) {
            return Err(deny("replayed".to_owned()));
        }
        self.accepted_grants
            .lock()
            .expect("grant log")
            .push(jwt.to_owned());
        Ok(())
    }
}

struct EchoHandler {
    calls: Arc<AtomicUsize>,
}

#[async_trait]
impl DialHandler for EchoHandler {
    fn handles(&self, service: &str) -> bool {
        DialScope::parse_service(service).is_ok() && service != "terminal.v1"
    }

    async fn handle(&self, dial: IncomingDial) -> Result<(), DialError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let IncomingDial { mut stream, .. } = dial;
        let mut bytes = [0_u8; 4];
        stream
            .read_exact(&mut bytes)
            .await
            .map_err(|error| DialError::from_io(&error))?;
        stream
            .write_all(&bytes)
            .await
            .map_err(|error| DialError::from_io(&error))?;
        Ok(())
    }
}

fn user(id: Uuid, role: Role) -> UserRecord {
    UserRecord {
        id,
        email: "dial@example.com".to_owned(),
        username: "dial".to_owned(),
        hashed_password: "not-a-password-hash".to_owned(),
        login_type: AuthMethod::Password,
        role,
        status: UserStatus::Active,
        created_at: chrono::Utc::now(),
        hashed_otp: None,
        otp_expires_at: None,
    }
}

async fn join(coordinator: &Coordinator, node: &Node, destination: bool) -> ConnectionHandle {
    let handle = coordinator
        .try_connect_for(node.node_id())
        .expect("coordinate connection");
    handle
        .hello(node, None, 0, destination)
        .await
        .expect("node hello");
    handle
}

fn spawn_destination_ack(handle: ConnectionHandle) {
    tokio::spawn(async move {
        while let Ok(response) = handle.recv().await {
            let Some(pb::coord_response::Msg::PeerUpdate(update)) = response.msg else {
                continue;
            };
            if update.reason == "tunnel"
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

async fn round_trip(mut stream: MeshStream, bytes: &[u8; 4]) {
    stream.write_all(bytes).await.expect("write dial bytes");
    let mut echoed = [0_u8; 4];
    stream
        .read_exact(&mut echoed)
        .await
        .expect("read dial echo");
    assert_eq!(&echoed, bytes);
    stream.abort();
}

#[tokio::test]
async fn scoped_backend_restores_owner_admin_app_and_tcp_and_denies_escape() {
    let coordinator = Coordinator::with_policy(InMemoryStore::new(), AllowAllPolicy);
    let agent_node = Node::generate().expect("agent identity");
    let agent_id = agent_node.node_id();
    let workspace_id = Uuid::new_v4();
    let owner_id = Uuid::new_v4();
    let agent_handle = join(&coordinator, &agent_node, true).await;
    spawn_destination_ack(agent_handle);

    let mesh = InProcessMesh::new();
    let listener = mesh.register(agent_id).expect("agent endpoint");
    let minter = Arc::new(DialMinter::new("https://dial.test"));
    let host_authorizer = Arc::new(HostAuthorizer {
        workspace_id,
        jwks: minter.jwks(),
        jtis: JtiSet::new(64),
        accepted_grants: Mutex::new(Vec::new()),
    });
    let calls = Arc::new(AtomicUsize::new(0));
    let host = Arc::new(
        DialHost::new(
            agent_id,
            Arc::new(EchoHandler {
                calls: Arc::clone(&calls),
            }) as Arc<dyn DialHandler>,
        )
        .with_authorizer(host_authorizer.clone()),
    );
    let _host_task = host.spawn(Arc::new(listener) as Arc<dyn StreamListener>);

    let server_node = Node::generate().expect("server identity");
    let server_handle = join(&coordinator, &server_node, false).await;
    let gateway = DialGateway::new(coordinator.clone(), server_handle).expect("dial gateway");
    let runner = gateway.clone();
    tokio::spawn(async move { runner.run().await });
    let dialer = Dialer::new(gateway, Arc::new(mesh)).with_timeout(WAIT);

    let store: Arc<dyn DialAgentStore> = Arc::new(Store {
        agent_id,
        facts: AgentDialFacts {
            workspace_id,
            organization_id: Uuid::new_v4(),
            owner_id,
            live: true,
        },
    });
    let backend = MeshAppDialBackend::new(
        dialer.clone(),
        MintAuthorizer::new(Authz::unwired(), Arc::clone(&store), Arc::clone(&minter)),
        coordinator.clone(),
    );
    let owner = user(owner_id, Role::Member);
    let service = format!("{APP_DIAL_SERVICE}:localhost:8080");

    // Owner app proxy flow: mint, present, verify, accept, and pump bytes.
    let app = backend
        .dial_upstream_for_user(&owner, None, workspace_id, agent_id, &service)
        .await
        .expect("owner app dial");
    round_trip(app, b"app!").await;

    // Session binding: the presented grant carried the agent's live
    // coordination session nonce - the exact value the agent's own coordinate
    // connection proved to this coordinator.
    let live_nonce = coordinator
        .node_session_nonce(agent_id)
        .expect("the agent holds a live coordinate session");
    let presented = host_authorizer
        .accepted_grants
        .lock()
        .expect("grant log")
        .first()
        .cloned()
        .expect("recorded app grant");
    let claims = decode_claims_unverified(&presented).expect("recorded grant decodes");
    assert_eq!(
        claims.nonce,
        libredev_mesh::ws::encode_session_nonce(&live_nonce),
        "app mints bind to the agent's live coordination session"
    );

    // Deployment admin uses the same authorized path.
    let admin = user(Uuid::new_v4(), Role::Owner);
    let admin_app = backend
        .dial_upstream_for_user(&admin, None, workspace_id, agent_id, &service)
        .await
        .expect("admin app dial");
    round_trip(admin_app, b"adm!").await;

    // SSH uses the same scoped path and is never an unauthenticated raw pipe.
    let ssh = backend
        .dial_upstream_for_user(
            &owner,
            None,
            workspace_id,
            agent_id,
            libredev_ssh::SSH_DIAL_SERVICE,
        )
        .await
        .expect("owner SSH dial");
    round_trip(ssh, b"ssh!").await;

    // Future direct CLI TCP forwarding needs workspace connect, not a share row.
    let tcp_service = format!("{TCP_DIAL_SERVICE}:localhost:8080");
    let tcp = backend
        .dial_upstream_for_user(&owner, None, workspace_id, agent_id, &tcp_service)
        .await
        .expect("owner TCP forward");
    round_trip(tcp, b"tcp!").await;

    // Replaying the exact server-minted app grant is refused by the host.
    let jwt = host_authorizer
        .accepted_grants
        .lock()
        .expect("grant log")
        .first()
        .cloned()
        .expect("recorded app grant");
    let error = dialer
        .dial_with_grant(agent_id, &service, owner.id, jwt)
        .await
        .expect_err("replayed server grant must deny");
    assert!(error.to_string().contains("replayed"), "{error}");

    // Cross-user/cross-org callers cannot mint even though the agent is live.
    let stranger = user(Uuid::new_v4(), Role::Member);
    let error = backend
        .dial_upstream_for_user(&stranger, None, workspace_id, agent_id, &service)
        .await
        .expect_err("cross-user app dial must deny");
    assert!(error.to_string().contains("connect permission"), "{error}");
    let error = backend
        .dial_upstream_for_user(
            &stranger,
            None,
            workspace_id,
            agent_id,
            libredev_ssh::SSH_DIAL_SERVICE,
        )
        .await
        .expect_err("cross-user SSH dial must deny");
    assert!(error.to_string().contains("connect permission"), "{error}");

    // A caller cannot substitute an unrelated workspace or agent at mint time.
    let error = backend
        .dial_upstream_for_user(&owner, None, Uuid::new_v4(), agent_id, &service)
        .await
        .expect_err("wrong-workspace app dial must deny");
    assert!(error.to_string().contains("workspace or agent"), "{error}");
    let error = backend
        .dial_upstream_for_user(&owner, None, workspace_id, Uuid::new_v4(), &service)
        .await
        .expect_err("wrong-agent app dial must deny");
    assert!(error.to_string().contains("not connected"), "{error}");

    // A range grant cannot be used for a port outside that range.
    let scope = DialScope::for_port_range(
        agent_id,
        workspace_id,
        APP_DIAL_SERVICE,
        "localhost",
        8080,
        8080,
    )
    .expect("exact scope");
    let error = backend
        .dial_scoped_for_user(&owner, None, scope, "app.v1:localhost:8081")
        .await
        .expect_err("wrong-port app dial must deny");
    assert!(error.to_string().contains("bad-port"), "{error}");

    // A correctly scoped grant from a foreign key is still forged.
    let foreign = DialSigningKey::generate();
    let forged = foreign
        .sign_dial(
            "https://dial.test",
            owner.id,
            DialScope::for_service(agent_id, workspace_id, &service).expect("scope"),
            "forged",
            Uuid::new_v4(),
            chrono::Utc::now(),
            DIAL_TTL_MAX,
        )
        .expect("foreign grant signs");
    let error = dialer
        .dial_with_grant(agent_id, &service, owner.id, forged)
        .await
        .expect_err("forged app grant must deny");
    let reason = error.to_string();
    assert!(
        reason.contains("bad-signature") || reason.contains("unknown-key"),
        "{reason}"
    );

    assert_eq!(
        calls.load(Ordering::SeqCst),
        4,
        "only owner app, admin app, owner SSH, and owner TCP reached the handler"
    );

    // Fail closed with no live coordination session: the backend refuses
    // instead of signing a grant no session-bound agent would accept.
    let orphan_coordinator = Coordinator::with_policy(InMemoryStore::new(), AllowAllPolicy);
    let orphan = MeshAppDialBackend::new(
        dialer.clone(),
        MintAuthorizer::new(Authz::unwired(), Arc::clone(&store), Arc::clone(&minter)),
        orphan_coordinator,
    );
    let error = orphan
        .dial_upstream_for_user(&owner, None, workspace_id, agent_id, &service)
        .await
        .expect_err("without a live session no grant may be minted");
    assert!(error.to_string().contains("not connected"), "{error}");
}
