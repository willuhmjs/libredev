//! Connection-scoped mesh coordination (spec 08).
//!
//! The transport owns WebSocket or SSE I/O. This module owns authentication,
//! subscriptions, bounded delivery, journals, and connection lifecycle.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex as StdMutex, MutexGuard as StdMutexGuard};
use std::time::{SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use tokio::sync::{Semaphore, mpsc};
use uuid::Uuid;

use crate::error::{Error, Result};
use crate::framing;
use crate::identity::Node as IdentityNode;
use crate::proto::libredev::mesh::v1 as pb;
use crate::resume::ResumeTokens;
pub use crate::store::PeerStore;
use crate::ula::{MeshAddr, is_legacy_mesh_addr};

pub const RESPONSE_BUFFER_LIMIT: usize = 512;
pub const REQUEST_BUFFER_LIMIT: usize = 32;
pub const JOURNAL_LIMIT: usize = 1024;
pub const PEER_OVERWRITTEN: &str = "peer_overwritten";
pub const TUNNEL_REFUSED: &str = "tunnel refused by policy";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ConnectionId(pub u64);

impl From<u64> for ConnectionId {
    fn from(value: u64) -> Self {
        Self(value)
    }
}

impl std::fmt::Display for ConnectionId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CloseReason {
    PeerOverwritten,
    ResponseOverflow,
    RequestOverflow,
    Disconnected,
    Lost,
    TransportClosed,
}

impl CloseReason {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PeerOverwritten => PEER_OVERWRITTEN,
            Self::ResponseOverflow => "response_overflow",
            Self::RequestOverflow => "request_overflow",
            Self::Disconnected => "disconnected",
            Self::Lost => "lost",
            Self::TransportClosed => "transport_closed",
        }
    }
}

impl std::fmt::Display for CloseReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameOutcome {
    Accepted,
    ReauthRequired,
    Closed(CloseReason),
}

/// Authorization hook for tunnels and subscription changes.
///
/// Every method denies by default. Implementations must opt in to each
/// operation they intend to authorize; a new or partially implemented policy
/// therefore cannot accidentally become an allow-all production policy.
#[async_trait]
pub trait CoordinationPolicy: Send + Sync + 'static {
    async fn allow_subscribe(&self, _source: Uuid, _destination: Uuid) -> Result<bool> {
        Ok(false)
    }

    async fn allow_unsubscribe(&self, _source: Uuid, _destination: Uuid) -> Result<bool> {
        Ok(false)
    }

    async fn allow_ready_for_handshake(&self, source: Uuid, destination: Uuid) -> Result<bool> {
        self.allow_subscribe(source, destination).await
    }
}

/// Explicit opt-in for tests and trusted embedded topologies. Production
/// deployments must install a principal-aware policy instead.
#[derive(Debug, Default)]
pub struct AllowAllPolicy;

#[async_trait]
impl CoordinationPolicy for AllowAllPolicy {
    async fn allow_subscribe(&self, _source: Uuid, _destination: Uuid) -> Result<bool> {
        Ok(true)
    }

    async fn allow_unsubscribe(&self, _source: Uuid, _destination: Uuid) -> Result<bool> {
        Ok(true)
    }
}

#[derive(Debug, Default)]
pub struct DenyAllPolicy;

#[async_trait]
impl CoordinationPolicy for DenyAllPolicy {
    async fn allow_subscribe(&self, _source: Uuid, _destination: Uuid) -> Result<bool> {
        Ok(false)
    }

    async fn allow_unsubscribe(&self, _source: Uuid, _destination: Uuid) -> Result<bool> {
        Ok(false)
    }
}

/// One transport connection. Its authenticated identity is optional until Hello.
/// A supplied principal must match the Hello UUID.
#[derive(Clone)]
pub struct ConnectionHandle {
    coordinator: Coordinator,
    id: ConnectionId,
    session_nonce: [u8; 32],
    principal: Option<Uuid>,
}

impl ConnectionHandle {
    #[must_use]
    pub const fn id(&self) -> ConnectionId {
        self.id
    }

    #[must_use]
    pub const fn connection_id(&self) -> ConnectionId {
        self.id
    }

    #[must_use]
    pub const fn session_nonce(&self) -> &[u8; 32] {
        &self.session_nonce
    }

    #[must_use]
    pub const fn principal(&self) -> Option<Uuid> {
        self.principal
    }

    pub async fn handle_frame(&self, frame: &[u8]) -> Result<FrameOutcome> {
        self.coordinator.handle_frame(self.id, frame).await
    }

    pub async fn handle_request(&self, request: pb::CoordRequest) -> Result<FrameOutcome> {
        self.coordinator.handle_request(self.id, request).await
    }

    pub async fn send_request(&self, request: &pb::CoordRequest) -> Result<FrameOutcome> {
        self.handle_frame(&framing::encode_request(request)?).await
    }

    pub async fn hello(
        &self,
        node: &IdentityNode,
        resume_token: Option<String>,
        last_seq: u64,
        destination: bool,
    ) -> Result<FrameOutcome> {
        self.handle_request(request(pb::coord_request::Msg::Hello(node.hello(
            &self.session_nonce,
            resume_token,
            last_seq,
            destination,
        ))))
        .await
    }

    /// Receive the next response. Accepted responses remain readable after close.
    pub async fn recv(&self) -> Result<pb::CoordResponse> {
        self.coordinator.recv(self.id).await
    }

    /// Receive and encode the next response as one length-prefixed envelope.
    pub async fn recv_frame(&self) -> Result<Vec<u8>> {
        framing::encode_response(&self.recv().await?)
    }

    pub fn try_recv(&self) -> Result<Option<pb::CoordResponse>> {
        self.coordinator.try_recv(self.id)
    }

    /// Tear down without `DeleteSelf`, producing `LOST` for subscribers.
    pub async fn close(&self) -> Result<()> {
        self.coordinator.mark_lost(self.id).await
    }

    #[must_use]
    pub fn close_reason(&self) -> Option<CloseReason> {
        self.coordinator.close_reason(self.id)
    }

    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.close_reason().is_some()
    }

    #[must_use]
    pub fn node_id(&self) -> Option<Uuid> {
        self.coordinator.connection_node_id(self.id)
    }
}

struct ConnectionState {
    session_nonce: [u8; 32],
    principal: Option<Uuid>,
    node_id: Option<Uuid>,
    identity_pub: Option<[u8; 32]>,
    destination: bool,
    authenticated: bool,
    closed: bool,
    close_reason: Option<CloseReason>,
    outgoing: Option<mpsc::Sender<pb::CoordResponse>>,
    incoming: Arc<tokio::sync::Mutex<mpsc::Receiver<pb::CoordResponse>>>,
    request_permits: Arc<Semaphore>,
    subscriptions: HashSet<Uuid>,
    seq: u64,
    journal: VecDeque<pb::PeerUpdate>,
}

#[derive(Clone)]
struct Resumable {
    identity_pub: [u8; 32],
    destination: bool,
    subscriptions: HashSet<Uuid>,
    seq: u64,
    journal: VecDeque<pb::PeerUpdate>,
    node: pb::Node,
}

impl Resumable {
    fn from_connection(connection: &ConnectionState, node: pb::Node) -> Option<Self> {
        Some(Self {
            identity_pub: connection.identity_pub?,
            destination: connection.destination,
            subscriptions: connection.subscriptions.clone(),
            seq: connection.seq,
            journal: connection.journal.clone(),
            node,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NodeStatus {
    Live,
    Lost,
}

/// Secret-free connection state exposed by [`Coordinator::sanitized_snapshot`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CoordinatorNodeStatus {
    Live,
    Lost,
}

/// One node in an in-process coordinator debug snapshot. Endpoints have
/// already been reduced to credential-free presentation strings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoordinatorNodeSnapshot {
    pub node_id: Uuid,
    pub status: CoordinatorNodeStatus,
    pub endpoints: Vec<String>,
}

/// One authorized tunnel pair. This records coordination authorization, not
/// proof that bytes currently flow in either direction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CoordinatorTunnelSnapshot {
    pub source_node_id: Uuid,
    pub destination_node_id: Uuid,
}

/// A consistent, deterministic view of the coordinator's in-memory topology.
/// No connection, nonce, resume, identity, or protobuf node state is included.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoordinatorSnapshot {
    pub nodes: Vec<CoordinatorNodeSnapshot>,
    pub tunnels: Vec<CoordinatorTunnelSnapshot>,
}

struct NodeState {
    node: pb::Node,
    connection: ConnectionId,
    destination: bool,
    status: NodeStatus,
}

struct State {
    connections: HashMap<ConnectionId, ConnectionState>,
    nodes: HashMap<Uuid, NodeState>,
    resumable: HashMap<Uuid, Resumable>,
    tunnels: HashSet<(Uuid, Uuid)>,
    node_seqs: HashMap<Uuid, u64>,
    next_connection: u64,
    epoch: u64,
    relay_map: pb::RelayMap,
}

impl Default for State {
    fn default() -> Self {
        Self {
            connections: HashMap::new(),
            nodes: HashMap::new(),
            resumable: HashMap::new(),
            tunnels: HashSet::new(),
            node_seqs: HashMap::new(),
            next_connection: 1,
            epoch: 1,
            relay_map: pb::RelayMap::default(),
        }
    }
}

struct Inner {
    state: StdMutex<State>,
    /// Serialize store writes and fanout with the state changes that caused them.
    /// Authorization waits happen before this lock so they do not block other connections.
    effects: tokio::sync::Mutex<()>,
    store: Arc<dyn PeerStore>,
    policy: Arc<dyn CoordinationPolicy>,
    resume: ResumeTokens,
}

/// Cheap clones share one authoritative in-memory coordination core.
#[derive(Clone)]
pub struct Coordinator {
    inner: Arc<Inner>,
}

impl Default for Coordinator {
    /// In-memory coordinator with fail-closed subscription authorization.
    /// Identity Hello/upsert remains available; tunnels require an explicit
    /// policy that permits the authenticated source/destination pair.
    fn default() -> Self {
        Self::new(crate::store::InMemoryStore::new())
    }
}

impl Coordinator {
    #[must_use]
    pub fn new<S>(store: S) -> Self
    where
        S: PeerStore,
    {
        Self::try_new(store).expect("operating system entropy unavailable")
    }

    pub fn try_new<S>(store: S) -> Result<Self>
    where
        S: PeerStore,
    {
        Ok(Self::with_parts(
            store,
            DenyAllPolicy,
            ResumeTokens::generate()?,
        ))
    }

    #[must_use]
    pub fn with_resume_tokens<S>(store: S, resume: ResumeTokens) -> Self
    where
        S: PeerStore,
    {
        Self::with_parts(store, DenyAllPolicy, resume)
    }

    /// Construct a coordinator with an explicit authorization policy,
    /// preserving the fallible entropy boundary of [`Self::try_new`].
    pub fn try_with_policy<S, P>(store: S, policy: P) -> Result<Self>
    where
        S: PeerStore,
        P: CoordinationPolicy,
    {
        Ok(Self::with_parts(store, policy, ResumeTokens::generate()?))
    }

    #[must_use]
    pub fn with_policy<S, P>(store: S, policy: P) -> Self
    where
        S: PeerStore,
        P: CoordinationPolicy,
    {
        Self::with_parts(
            store,
            policy,
            ResumeTokens::generate().expect("operating system entropy unavailable"),
        )
    }

    #[must_use]
    pub fn with_parts<S, P>(store: S, policy: P, resume: ResumeTokens) -> Self
    where
        S: PeerStore,
        P: CoordinationPolicy,
    {
        Self {
            inner: Arc::new(Inner {
                state: StdMutex::new(State::default()),
                effects: tokio::sync::Mutex::new(()),
                store: Arc::new(store),
                policy: Arc::new(policy),
                resume,
            }),
        }
    }

    #[must_use]
    pub fn resume_tokens(&self) -> ResumeTokens {
        self.inner.resume.clone()
    }

    #[must_use]
    pub fn store(&self) -> Arc<dyn PeerStore> {
        self.inner.store.clone()
    }

    /// Open a connection with a fresh server-generated proof nonce.
    #[must_use]
    pub fn connect(&self) -> ConnectionHandle {
        self.try_connect()
            .expect("operating system entropy unavailable")
    }

    pub fn try_connect(&self) -> Result<ConnectionHandle> {
        let mut nonce = [0u8; 32];
        getrandom::fill(&mut nonce).map_err(|e| Error::Coordination(e.to_string()))?;
        Ok(self.connect_with_nonce(nonce))
    }

    /// Open a connection with a nonce generated by the transport adapter.
    #[must_use]
    pub fn connect_with_nonce(&self, session_nonce: [u8; 32]) -> ConnectionHandle {
        self.connect_inner(None, session_nonce)
    }

    /// Open a connection bound to an authenticated participant UUID.
    #[must_use]
    pub fn connect_for(&self, principal: Uuid, session_nonce: [u8; 32]) -> ConnectionHandle {
        self.connect_inner(Some(principal), session_nonce)
    }

    pub fn try_connect_for(&self, principal: Uuid) -> Result<ConnectionHandle> {
        let mut nonce = [0u8; 32];
        getrandom::fill(&mut nonce).map_err(|e| Error::Coordination(e.to_string()))?;
        Ok(self.connect_for(principal, nonce))
    }

    fn connect_inner(&self, principal: Option<Uuid>, session_nonce: [u8; 32]) -> ConnectionHandle {
        let (tx, rx) = mpsc::channel(RESPONSE_BUFFER_LIMIT);
        let id = {
            let mut state = lock(&self.inner.state);
            let id = ConnectionId(state.next_connection);
            state.next_connection = state.next_connection.saturating_add(1);
            state.connections.insert(
                id,
                ConnectionState {
                    session_nonce,
                    principal,
                    node_id: None,
                    identity_pub: None,
                    destination: false,
                    authenticated: false,
                    closed: false,
                    close_reason: None,
                    outgoing: Some(tx),
                    incoming: Arc::new(tokio::sync::Mutex::new(rx)),
                    request_permits: Arc::new(Semaphore::new(REQUEST_BUFFER_LIMIT)),
                    subscriptions: HashSet::new(),
                    seq: 0,
                    journal: VecDeque::new(),
                },
            );
            id
        };
        ConnectionHandle {
            coordinator: self.clone(),
            id,
            session_nonce,
            principal,
        }
    }

    #[must_use]
    pub fn connection(&self, id: ConnectionId) -> Option<ConnectionHandle> {
        let state = lock(&self.inner.state);
        let connection = state.connections.get(&id)?;
        Some(ConnectionHandle {
            coordinator: self.clone(),
            id,
            session_nonce: connection.session_nonce,
            principal: connection.principal,
        })
    }

    /// Process one length-prefixed request envelope for an explicit connection.
    pub async fn handle_frame(&self, id: ConnectionId, frame: &[u8]) -> Result<FrameOutcome> {
        let request = framing::decode_request(frame)?;
        self.handle_request(id, request).await
    }

    /// Process an already decoded request for an explicit connection.
    pub async fn handle_request(
        &self,
        id: ConnectionId,
        request: pb::CoordRequest,
    ) -> Result<FrameOutcome> {
        let permits = {
            let state = lock(&self.inner.state);
            let connection = state
                .connections
                .get(&id)
                .ok_or_else(|| Error::Coordination("unknown connection".into()))?;
            if connection.closed {
                return Ok(FrameOutcome::Closed(
                    connection
                        .close_reason
                        .unwrap_or(CloseReason::TransportClosed),
                ));
            }
            connection.request_permits.clone()
        };
        let Ok(permit) = permits.try_acquire_owned() else {
            self.close_with_reason(id, CloseReason::RequestOverflow)
                .await;
            return Ok(FrameOutcome::Closed(CloseReason::RequestOverflow));
        };
        let result = self.dispatch(id, request).await;
        drop(permit);
        result
    }

    async fn dispatch(&self, id: ConnectionId, request: pb::CoordRequest) -> Result<FrameOutcome> {
        let body = request
            .msg
            .ok_or_else(|| Error::Coordination("empty coordination request".into()))?;
        match body {
            pb::coord_request::Msg::Hello(hello) => self.hello(id, hello).await,
            pb::coord_request::Msg::UpsertSelf(node) => self.upsert_self(id, node).await,
            pb::coord_request::Msg::DeleteSelf(delete) => self.delete_self(id, delete.reason).await,
            pb::coord_request::Msg::Subscribe(subscribe) => {
                self.subscribe(id, subscribe.node_id, false).await
            }
            pb::coord_request::Msg::Unsubscribe(unsubscribe) => {
                self.subscribe(id, unsubscribe.node_id, true).await
            }
            pb::coord_request::Msg::ReadyForHandshake(node_id) => {
                self.ready_for_handshake(id, &node_id).await
            }
            pb::coord_request::Msg::Resume(refresh) => self.resume_refresh(id, refresh).await,
        }
    }

    #[allow(clippy::too_many_lines)]
    async fn hello(&self, id: ConnectionId, hello: pb::Hello) -> Result<FrameOutcome> {
        let node_id = Uuid::parse_str(&hello.node_id)
            .map_err(|e| Error::Coordination(format!("bad node_id: {e}")))?;
        let identity_pub: [u8; 32] = hello
            .identity_pub
            .as_slice()
            .try_into()
            .map_err(|_| Error::Coordination("identity_pub must be 32 bytes".into()))?;
        let node_pub: [u8; 32] = hello
            .node_pub
            .as_slice()
            .try_into()
            .map_err(|_| Error::Coordination("node_pub must be 32 bytes".into()))?;
        let (nonce, principal, already_authenticated) = {
            let state = lock(&self.inner.state);
            let connection = state
                .connections
                .get(&id)
                .ok_or_else(|| Error::Coordination("unknown connection".into()))?;
            if connection.closed {
                return Ok(FrameOutcome::Closed(
                    connection
                        .close_reason
                        .unwrap_or(CloseReason::TransportClosed),
                ));
            }
            (
                connection.session_nonce,
                connection.principal,
                connection.authenticated,
            )
        };
        if already_authenticated {
            return Err(Error::Coordination(
                "Hello is only valid once per connection".into(),
            ));
        }
        if principal.is_some_and(|principal| principal != node_id) {
            return Err(Error::Coordination(
                "Hello node_id does not match authenticated principal".into(),
            ));
        }
        if !hello.session_nonce.is_empty() && hello.session_nonce != nonce {
            return Err(Error::Coordination("session nonce mismatch".into()));
        }
        IdentityNode::verify_proof(&identity_pub, &node_pub, &nonce, &hello.node_proof)
            .map_err(|e| Error::Coordination(e.to_string()))?;

        let now = now_unix();
        let resume_token = hello.resume_token.as_deref();
        if let Some(token) = resume_token
            && self.inner.resume.verify_for(token, node_id, now).is_err()
        {
            return Ok(FrameOutcome::ReauthRequired);
        }
        // Every Hello is a new authorization decision, not a way to inherit
        // previously granted access after RBAC changed. Validate a resumed
        // identity and re-check both outgoing subscriptions and incoming
        // destination tunnels before any journal data is replayed.
        let resume_state = if resume_token.is_some() {
            let candidate = {
                let state = lock(&self.inner.state);
                let old_connection = state.nodes.get(&node_id).map(|node| node.connection);
                let previous_node = state.nodes.get(&node_id).map(|node| node.node.clone());
                state.resumable.get(&node_id).cloned().or_else(|| {
                    old_connection.and_then(|old_id| {
                        let old = state.connections.get(&old_id)?;
                        let node = previous_node?;
                        Resumable::from_connection(old, node)
                    })
                })
            };
            let Some(candidate) = candidate else {
                return Ok(FrameOutcome::ReauthRequired);
            };
            if candidate.identity_pub != identity_pub
                || candidate.node.node_pub != node_pub
                || hello.last_seq > candidate.seq
            {
                return Ok(FrameOutcome::ReauthRequired);
            }
            for destination in &candidate.subscriptions {
                let allowed = match self
                    .inner
                    .policy
                    .allow_subscribe(node_id, *destination)
                    .await
                {
                    Ok(allowed) => allowed,
                    Err(error) => {
                        tracing::warn!(%error, %node_id, %destination, "resume subscription authorization failed; revoking access");
                        false
                    }
                };
                if !allowed {
                    self.revoke_node_access(node_id);
                    return Ok(FrameOutcome::ReauthRequired);
                }
            }
            Some(candidate)
        } else {
            None
        };
        let existing_tunnels = {
            let state = lock(&self.inner.state);
            state
                .tunnels
                .iter()
                .filter(|(source, destination)| {
                    if resume_token.is_some() {
                        *source == node_id || *destination == node_id
                    } else {
                        // Outgoing tunnels are cleared by a full Hello below;
                        // incoming tunnels need an explicit preservation check.
                        *destination == node_id
                    }
                })
                .copied()
                .collect::<Vec<_>>()
        };
        for (source, destination) in existing_tunnels {
            let decision = if source == node_id {
                self.inner.policy.allow_subscribe(source, destination).await
            } else {
                self.inner
                    .policy
                    .allow_ready_for_handshake(source, destination)
                    .await
            };
            let allowed = match decision {
                Ok(allowed) => allowed,
                Err(error) => {
                    tracing::warn!(%error, %source, %destination, "resume tunnel authorization failed; revoking access");
                    false
                }
            };
            if !allowed {
                if resume_token.is_some() {
                    self.revoke_node_access(node_id);
                    return Ok(FrameOutcome::ReauthRequired);
                }
                // A full Hello may preserve still-authorized incoming
                // tunnels, but a revoked pair is removed before the new
                // connection can receive source updates.
                lock(&self.inner.state)
                    .tunnels
                    .remove(&(source, destination));
            }
        }
        let resume_message = match resume_token {
            Some(token) => match self.inner.resume.refresh(token, node_id, now) {
                Ok(message) => message,
                Err(_) => return Ok(FrameOutcome::ReauthRequired),
            },
            None => self.inner.resume.mint(node_id, now)?,
        };

        let (node, close_event) = {
            let mut state = lock(&self.inner.state);
            {
                let connection = state.connections.get(&id).ok_or_else(|| {
                    Error::Coordination("connection disappeared during Hello".into())
                })?;
                if connection.closed {
                    return Ok(FrameOutcome::Closed(
                        connection
                            .close_reason
                            .unwrap_or(CloseReason::TransportClosed),
                    ));
                }
                if connection.authenticated {
                    return Err(Error::Coordination(
                        "Hello is only valid once per connection".into(),
                    ));
                }
            }

            let old_connection = state.nodes.get(&node_id).map(|node| node.connection);
            let previous_node = state.nodes.get(&node_id).map(|node| node.node.clone());

            if let Some(old_id) = old_connection
                && old_id != id
            {
                let _ = close_locked(&mut state, old_id, CloseReason::PeerOverwritten);
            }
            state.resumable.remove(&node_id);
            if resume_state.is_none() {
                state.tunnels.retain(|(source, _)| *source != node_id);
            }

            let node_seq = next_node_seq(&mut state, node_id);
            let mut node = if let Some(resume_state) = &resume_state {
                previous_node.unwrap_or_else(|| resume_state.node.clone())
            } else {
                empty_node(node_id, node_pub)
            };
            node.node_seq = node_seq;
            node.node_pub = node_pub.to_vec();
            node.mesh_addr = MeshAddr::from_uuid(node_id).to_string();
            node.as_of = Some(timestamp_now());
            let destination = resume_state
                .as_ref()
                .map_or(hello.destination, |resume| resume.destination);
            state.nodes.insert(
                node_id,
                NodeState {
                    node: node.clone(),
                    connection: id,
                    destination,
                    status: NodeStatus::Live,
                },
            );

            let init = pb::Init {
                epoch: state.epoch,
                node_id: node_id.to_string(),
                relay_map: Some(state.relay_map.clone()),
                resumed: resume_state.is_some(),
            };
            {
                let connection = state.connections.get_mut(&id).ok_or_else(|| {
                    Error::Coordination("connection disappeared during Hello".into())
                })?;
                connection.node_id = Some(node_id);
                connection.identity_pub = Some(identity_pub);
                connection.destination = destination;
                connection.authenticated = true;
                connection.subscriptions.clear();
                connection.seq = 0;
                connection.journal.clear();
                if let Some(resume_state) = resume_state {
                    connection.subscriptions = resume_state.subscriptions;
                    connection.seq = resume_state.seq;
                    connection.journal = resume_state.journal;
                }
            }

            let replay = state
                .connections
                .get(&id)
                .map_or_else(Vec::new, |connection| {
                    connection
                        .journal
                        .iter()
                        .filter(|update| update.seq > hello.last_seq)
                        .cloned()
                        .collect::<Vec<_>>()
                });
            let source_updates = if resume_token.is_none() && destination {
                incoming_source_updates(&state, node_id)
            } else {
                Vec::new()
            };

            let mut close_event = None;
            let initial = [
                response(pb::coord_response::Msg::Init(init)),
                response(pb::coord_response::Msg::Refreshed(resume_message)),
            ];
            for initial_response in initial {
                if let Some(event) = queue_locked(&mut state, id, initial_response) {
                    close_event = Some(event);
                    break;
                }
            }
            if close_event.is_none() {
                for update in replay {
                    if let Some(event) = queue_locked(
                        &mut state,
                        id,
                        response(pb::coord_response::Msg::PeerUpdate(update)),
                    ) {
                        close_event = Some(event);
                        break;
                    }
                }
            }
            if close_event.is_none() {
                for update in source_updates {
                    if let Some(event) = queue_update_locked(&mut state, id, &update) {
                        close_event = Some(event);
                        break;
                    }
                }
            }
            (node, close_event)
        };

        let _effects = self.inner.effects.lock().await;
        if let Some(event) = close_event {
            self.process_close_event_committed(event).await;
            return Err(Error::Coordination(format!(
                "connection closed during Hello: {}",
                self.close_reason(id)
                    .unwrap_or(CloseReason::TransportClosed)
            )));
        }
        let is_current = lock(&self.inner.state)
            .nodes
            .get(&node_id)
            .is_some_and(|current| {
                current.connection == id && current.node.node_seq == node.node_seq
            });
        if !is_current {
            return connection_outcome(&lock(&self.inner.state), id);
        }
        self.inner.store.put_node(node_id, node.clone()).await;
        self.broadcast_update_committed(UpdateEvent {
            node_id,
            node: Some(node),
            kind: pb::peer_update::Kind::Upsert,
            reason: "hello".into(),
        })
        .await;
        Ok(FrameOutcome::Accepted)
    }

    /// Remove all live and resumable access for a node after a resumed
    /// session fails reauthorization. Sequence numbers remain monotonic, but
    /// old subscriptions and journal payloads cannot be replayed later.
    fn revoke_node_access(&self, node_id: Uuid) {
        let mut state = lock(&self.inner.state);
        state
            .tunnels
            .retain(|(source, destination)| *source != node_id && *destination != node_id);
        for connection in state
            .connections
            .values_mut()
            .filter(|connection| connection.node_id == Some(node_id))
        {
            connection.subscriptions.clear();
            connection.journal.clear();
        }
        if let Some(resumable) = state.resumable.get_mut(&node_id) {
            resumable.subscriptions.clear();
            resumable.journal.clear();
        }
    }

    async fn upsert_self(&self, id: ConnectionId, mut node: pb::Node) -> Result<FrameOutcome> {
        let (node_id, expected_pub) = authenticated_node(&lock(&self.inner.state), id)?;
        if node.node_pub != expected_pub {
            return Err(Error::Coordination(
                "UpsertSelf cannot change the authenticated node key".into(),
            ));
        }
        let derived = MeshAddr::from_uuid(node_id);
        if node.mesh_addr.is_empty() {
            node.mesh_addr = derived.to_string();
        } else {
            let supplied = node
                .mesh_addr
                .parse::<MeshAddr>()
                .map_err(|e| Error::Coordination(e.to_string()))?;
            if supplied != derived {
                // Rolling-upgrade seam: a pre-C07 client still advertises the
                // old zero-subnet derivation of its own node id. Accept it
                // once, store the current /64-per-node derivation, and the
                // mesh converges as peers refresh. Any other address stays
                // a protocol error.
                if !is_legacy_mesh_addr(supplied.ipv6(), node_id) {
                    return Err(Error::Coordination(
                        "mesh_addr does not match node_id derivation".into(),
                    ));
                }
                node.mesh_addr = derived.to_string();
            }
        }
        let node = {
            let mut state = lock(&self.inner.state);
            authenticated_node(&state, id)?;
            let node_seq = next_node_seq(&mut state, node_id);
            node.node_seq = node_seq;
            node.as_of = Some(timestamp_now());
            let current = state
                .nodes
                .get_mut(&node_id)
                .ok_or_else(|| Error::Coordination("authenticated node is not live".into()))?;
            current.node = node.clone();
            node
        };
        let _effects = self.inner.effects.lock().await;
        let is_current = lock(&self.inner.state)
            .nodes
            .get(&node_id)
            .is_some_and(|current| {
                current.connection == id && current.node.node_seq == node.node_seq
            });
        if !is_current {
            return connection_outcome(&lock(&self.inner.state), id);
        }
        self.inner.store.put_node(node_id, node.clone()).await;
        self.broadcast_update_committed(UpdateEvent {
            node_id,
            node: Some(node),
            kind: pb::peer_update::Kind::Upsert,
            reason: "upsert_self".into(),
        })
        .await;
        Ok(FrameOutcome::Accepted)
    }

    async fn delete_self(&self, id: ConnectionId, reason: String) -> Result<FrameOutcome> {
        authenticated_node(&lock(&self.inner.state), id)?;
        self.close_with_reason_and_message(id, CloseReason::Disconnected, reason)
            .await;
        Ok(FrameOutcome::Closed(CloseReason::Disconnected))
    }

    async fn subscribe(
        &self,
        id: ConnectionId,
        destination: String,
        unsubscribe: bool,
    ) -> Result<FrameOutcome> {
        let (source, _) = authenticated_node(&lock(&self.inner.state), id)?;
        let destination = Uuid::parse_str(&destination)
            .map_err(|e| Error::Coordination(format!("bad subscription node_id: {e}")))?;
        if source == destination {
            self.send_error(id, "cannot subscribe to self").await?;
            return Ok(FrameOutcome::Accepted);
        }
        let allowed = if unsubscribe {
            self.inner
                .policy
                .allow_unsubscribe(source, destination)
                .await?
        } else {
            self.inner
                .policy
                .allow_subscribe(source, destination)
                .await?
        };
        if !allowed {
            self.send_error(id, TUNNEL_REFUSED).await?;
            return Ok(FrameOutcome::Accepted);
        }
        let _effects = self.inner.effects.lock().await;
        let (destination_state, source_node) = {
            let mut state = lock(&self.inner.state);
            authenticated_node(&state, id)?;
            let connection = state.connections.get_mut(&id).ok_or_else(|| {
                Error::Coordination("connection disappeared during Subscribe".into())
            })?;
            if unsubscribe {
                connection.subscriptions.remove(&destination);
                state.tunnels.remove(&(source, destination));
                return Ok(FrameOutcome::Accepted);
            }
            connection.subscriptions.insert(destination);
            state.tunnels.insert((source, destination));
            let destination_state = state
                .nodes
                .get(&destination)
                .map(|node| (node.node.clone(), node.status, node.destination));
            let source_node = state.nodes.get(&source).map(|node| node.node.clone());
            (destination_state, source_node)
        };

        if let Some((node, status, _)) = &destination_state {
            let kind = if *status == NodeStatus::Lost {
                pb::peer_update::Kind::Lost
            } else {
                pb::peer_update::Kind::Upsert
            };
            self.send_update_to_connection_committed(
                id,
                UpdateEvent {
                    node_id: destination,
                    node: Some(node.clone()),
                    kind,
                    reason: "subscribe".into(),
                },
            )
            .await;
        }
        if let Some((_, _, true)) = destination_state
            && let Some(source_node) = source_node
        {
            self.send_update_to_node_committed(
                destination,
                UpdateEvent {
                    node_id: source,
                    node: Some(source_node),
                    kind: pb::peer_update::Kind::Upsert,
                    reason: "tunnel".into(),
                },
            )
            .await;
        }
        Ok(FrameOutcome::Accepted)
    }

    async fn ready_for_handshake(
        &self,
        id: ConnectionId,
        source_bytes: &[u8],
    ) -> Result<FrameOutcome> {
        let (destination, _) = authenticated_node(&lock(&self.inner.state), id)?;
        let source = parse_node_id(source_bytes)?;
        let allowed = {
            let state = lock(&self.inner.state);
            state.tunnels.contains(&(source, destination))
                && state.nodes.get(&destination).is_some_and(|node| {
                    node.connection == id && node.status == NodeStatus::Live && node.destination
                })
        };
        if !allowed
            || !self
                .inner
                .policy
                .allow_ready_for_handshake(source, destination)
                .await?
        {
            self.send_error(id, TUNNEL_REFUSED).await?;
            return Ok(FrameOutcome::Accepted);
        }
        let effects = self.inner.effects.lock().await;
        let (still_allowed, node) = {
            let state = lock(&self.inner.state);
            let destination_node = state.nodes.get(&destination);
            let still_allowed = state.tunnels.contains(&(source, destination))
                && destination_node.is_some_and(|node| {
                    node.connection == id && node.status == NodeStatus::Live && node.destination
                });
            (
                still_allowed,
                destination_node.map(|node| node.node.clone()),
            )
        };
        if !still_allowed {
            drop(effects);
            self.send_error(id, TUNNEL_REFUSED).await?;
            return Ok(FrameOutcome::Accepted);
        }
        self.send_update_to_node_committed(
            source,
            UpdateEvent {
                node_id: destination,
                node,
                kind: pb::peer_update::Kind::ReadyForHandshake,
                reason: "ready_for_handshake".into(),
            },
        )
        .await;
        Ok(FrameOutcome::Accepted)
    }

    async fn resume_refresh(
        &self,
        id: ConnectionId,
        refresh: pb::ResumeRefresh,
    ) -> Result<FrameOutcome> {
        let (node_id, _) = authenticated_node(&lock(&self.inner.state), id)?;
        let now = now_unix();
        let Ok(message) = self
            .inner
            .resume
            .refresh(&refresh.resume_token, node_id, now)
        else {
            return Ok(FrameOutcome::ReauthRequired);
        };
        let _effects = self.inner.effects.lock().await;
        {
            let mut state = lock(&self.inner.state);
            authenticated_node(&state, id)?;
            let current_seq = state
                .connections
                .get(&id)
                .ok_or_else(|| Error::Coordination("unknown connection".into()))?
                .seq;
            if refresh.last_seq > current_seq {
                return Ok(FrameOutcome::ReauthRequired);
            }
            if let Some(connection) = state.connections.get_mut(&id) {
                connection
                    .journal
                    .retain(|update| update.seq > refresh.last_seq);
            }
        }
        self.send_response_committed(id, response(pb::coord_response::Msg::Refreshed(message)))
            .await?;
        Ok(FrameOutcome::Accepted)
    }

    /// Mark a transport as ungracefully closed and fan out LOST.
    pub async fn mark_lost(&self, id: ConnectionId) -> Result<()> {
        self.close_with_reason(id, CloseReason::Lost).await;
        Ok(())
    }

    /// Mark a node lost when only its participant UUID is available.
    pub async fn mark_node_lost(&self, node_id: Uuid) -> Result<()> {
        let id = {
            let state = lock(&self.inner.state);
            state.nodes.get(&node_id).map(|node| node.connection)
        };
        if let Some(id) = id {
            self.mark_lost(id).await?;
        }
        Ok(())
    }

    async fn close_with_reason(&self, id: ConnectionId, reason: CloseReason) {
        self.close_with_reason_and_message(id, reason, reason.as_str().to_string())
            .await;
    }

    async fn close_with_reason_and_message(
        &self,
        id: ConnectionId,
        reason: CloseReason,
        message: String,
    ) {
        let message = if message.is_empty() {
            reason.as_str().to_string()
        } else {
            message
        };
        let event = {
            let mut state = lock(&self.inner.state);
            close_locked(&mut state, id, reason).map(|event| event.with_message(message))
        };
        if let Some(event) = event {
            let _effects = self.inner.effects.lock().await;
            self.process_close_event_committed(event).await;
        }
    }

    async fn process_close_event_committed(&self, event: CloseEvent) {
        self.process_close_events_committed(VecDeque::from([event]))
            .await;
    }

    async fn process_close_events_committed(&self, mut pending: VecDeque<CloseEvent>) {
        while let Some(event) = pending.pop_front() {
            let (node_id, connection) = event.identity();
            {
                let state = lock(&self.inner.state);
                if state
                    .nodes
                    .get(&node_id)
                    .is_some_and(|node| node.connection != connection)
                {
                    continue;
                }
            }
            let update = match event {
                CloseEvent::Lost {
                    node_id,
                    node,
                    message,
                    ..
                } => UpdateEvent {
                    node_id,
                    node: Some(node),
                    kind: pb::peer_update::Kind::Lost,
                    reason: message,
                },
                CloseEvent::Disconnected {
                    node_id, message, ..
                } => {
                    self.inner.store.remove_node(node_id).await;
                    UpdateEvent {
                        node_id,
                        node: None,
                        kind: pb::peer_update::Kind::Disconnected,
                        reason: message,
                    }
                }
            };
            let disconnected = update.kind == pb::peer_update::Kind::Disconnected;
            pending.extend(self.fanout_update(&update));
            if disconnected {
                lock(&self.inner.state)
                    .tunnels
                    .retain(|(source, destination)| *source != node_id && *destination != node_id);
            }
        }
    }

    async fn send_error(&self, id: ConnectionId, message: &str) -> Result<()> {
        self.send_response(id, response(pb::coord_response::Msg::Error(message.into())))
            .await
    }

    /// Queue a response for a transport, closing on overflow rather than dropping.
    pub async fn send_response(&self, id: ConnectionId, response: pb::CoordResponse) -> Result<()> {
        let _effects = self.inner.effects.lock().await;
        self.send_response_committed(id, response).await
    }

    async fn send_response_committed(
        &self,
        id: ConnectionId,
        response: pb::CoordResponse,
    ) -> Result<()> {
        let event = {
            let mut state = lock(&self.inner.state);
            queue_locked(&mut state, id, response)
        };
        if let Some(event) = event {
            let reason = self
                .close_reason(id)
                .unwrap_or(CloseReason::TransportClosed);
            self.process_close_event_committed(event).await;
            return Err(Error::Coordination(format!("connection closed: {reason}")));
        }
        let connection = lock(&self.inner.state)
            .connections
            .get(&id)
            .map(|connection| (connection.closed, connection.close_reason));
        match connection {
            Some((false, _)) => Ok(()),
            Some((true, reason)) => Err(Error::Coordination(format!(
                "connection closed: {}",
                reason.unwrap_or(CloseReason::TransportClosed)
            ))),
            None => Err(Error::Coordination("unknown connection".into())),
        }
    }

    async fn send_update_to_connection_committed(&self, id: ConnectionId, event: UpdateEvent) {
        let close_event = {
            let mut state = lock(&self.inner.state);
            queue_update_locked(&mut state, id, &event)
        };
        if let Some(event) = close_event {
            self.process_close_event_committed(event).await;
        }
    }

    async fn send_update_to_node_committed(&self, node_id: Uuid, event: UpdateEvent) {
        let close_event = {
            let mut state = lock(&self.inner.state);
            let connection = state
                .nodes
                .get(&node_id)
                .and_then(|node| (node.status == NodeStatus::Live).then_some(node.connection));
            if let Some(connection) = connection {
                queue_update_locked(&mut state, connection, &event)
            } else {
                let epoch = state.epoch;
                if let Some(resumable) = state.resumable.get_mut(&node_id) {
                    resumable.seq = resumable.seq.saturating_add(1);
                    append_journal(resumable.seq, &mut resumable.journal, &event, epoch);
                }
                None
            }
        };
        if let Some(event) = close_event {
            self.process_close_event_committed(event).await;
        }
    }

    async fn broadcast_update_committed(&self, event: UpdateEvent) {
        let close_events = self.fanout_update(&event);
        self.process_close_events_committed(close_events).await;
    }

    fn fanout_update(&self, event: &UpdateEvent) -> VecDeque<CloseEvent> {
        let mut state = lock(&self.inner.state);
        let recipients = state
            .connections
            .iter()
            .filter(|(_, connection)| should_receive(connection, &state.tunnels, event))
            .map(|(id, _)| *id)
            .collect::<Vec<_>>();
        let mut close_events = VecDeque::new();
        for id in recipients {
            if let Some(event) = queue_update_locked(&mut state, id, event) {
                close_events.push_back(event);
            }
        }
        let resumable_recipients = state
            .resumable
            .iter()
            .filter(|(node_id, resumable)| {
                should_receive_resumable(**node_id, resumable, &state.tunnels, event)
            })
            .map(|(node_id, _)| *node_id)
            .collect::<Vec<_>>();
        let epoch = state.epoch;
        for node_id in resumable_recipients {
            if let Some(resumable) = state.resumable.get_mut(&node_id) {
                resumable.seq = resumable.seq.saturating_add(1);
                append_journal(resumable.seq, &mut resumable.journal, event, epoch);
            }
        }
        close_events
    }

    /// Replace the relay map and push it to every live stream.
    pub async fn set_relay_map(&self, relay_map: pb::RelayMap) -> Result<()> {
        let _effects = self.inner.effects.lock().await;
        let ids = {
            let mut state = lock(&self.inner.state);
            state.relay_map = relay_map.clone();
            state
                .connections
                .iter()
                .filter(|(_, connection)| connection.authenticated && !connection.closed)
                .map(|(id, _)| *id)
                .collect::<Vec<_>>()
        };
        let mut first_error = None;
        for id in ids {
            if let Err(error) = self
                .send_response_committed(
                    id,
                    response(pb::coord_response::Msg::RelayMap(pb::RelayMapUpdate {
                        relay_map: Some(relay_map.clone()),
                    })),
                )
                .await
                && first_error.is_none()
            {
                first_error = Some(error);
            }
        }
        first_error.map_or(Ok(()), Err)
    }

    /// Queue an in-band relay token for a follow-up HTTP transport.
    pub async fn send_relay_token(&self, id: ConnectionId, token: pb::RelayToken) -> Result<()> {
        self.send_response(id, response(pb::coord_response::Msg::RelayToken(token)))
            .await
    }

    #[must_use]
    pub fn epoch(&self) -> u64 {
        lock(&self.inner.state).epoch
    }

    #[must_use]
    pub fn relay_map(&self) -> pb::RelayMap {
        lock(&self.inner.state).relay_map.clone()
    }

    #[must_use]
    pub fn close_reason(&self, id: ConnectionId) -> Option<CloseReason> {
        lock(&self.inner.state)
            .connections
            .get(&id)
            .and_then(|connection| connection.close_reason)
    }

    #[must_use]
    pub fn connection_node_id(&self, id: ConnectionId) -> Option<Uuid> {
        lock(&self.inner.state)
            .connections
            .get(&id)
            .and_then(|connection| connection.node_id)
    }

    /// The session nonce of the node's *currently live* coordination
    /// connection, or `None` when the node is unknown, lost, or its
    /// connection is closed.
    ///
    /// This is a deliberate in-process-only exposure: the nonce is proof
    /// material for the connection and is never placed on the wire, so only
    /// code that holds the coordinator handle itself (the deployment's own
    /// leader replica) can read it. The dial-mint path uses it to bind a
    /// grant to the exact coordination session the agent is serving right
    /// now, so a grant captured before first acceptance cannot be replayed
    /// on a different session (spec 37 session binding).
    #[must_use]
    pub fn node_session_nonce(&self, node_id: Uuid) -> Option<[u8; 32]> {
        let state = lock(&self.inner.state);
        let node = state.nodes.get(&node_id)?;
        if node.status != NodeStatus::Live {
            return None;
        }
        state
            .connections
            .get(&node.connection)
            .filter(|connection| !connection.closed)
            .map(|connection| connection.session_nonce)
    }

    pub async fn node_snapshot(&self, node_id: Uuid) -> Option<pb::Node> {
        let snapshot = lock(&self.inner.state)
            .nodes
            .get(&node_id)
            .map(|node| node.node.clone());
        match snapshot {
            Some(node) => Some(node),
            None => self.inner.store.get_node(node_id).await,
        }
    }

    #[must_use]
    pub fn nodes(&self) -> Vec<pb::Node> {
        lock(&self.inner.state)
            .nodes
            .values()
            .map(|node| node.node.clone())
            .collect()
    }

    /// Project the current topology for the deployment-read debug view.
    ///
    /// One state lock makes nodes and authorized pairs a consistent snapshot.
    /// The projection never clones `pb::Node`: key material, mesh addresses,
    /// sequence numbers, and relay metadata stay inside the coordinator. Node
    /// and tunnel rows are sorted so repeated reads have stable presentation.
    /// Endpoint strings are sanitized here, before they can reach an HTTP or
    /// logging boundary; the coordinator's own state machine is not mutated.
    #[must_use]
    pub fn sanitized_snapshot(&self) -> CoordinatorSnapshot {
        let state = lock(&self.inner.state);
        let mut nodes = state
            .nodes
            .iter()
            .map(|(node_id, node)| CoordinatorNodeSnapshot {
                node_id: *node_id,
                status: match node.status {
                    NodeStatus::Live => CoordinatorNodeStatus::Live,
                    NodeStatus::Lost => CoordinatorNodeStatus::Lost,
                },
                endpoints: node
                    .node
                    .endpoints
                    .iter()
                    .map(|endpoint| sanitize_endpoint(endpoint))
                    .collect(),
            })
            .collect::<Vec<_>>();
        nodes.sort_by_key(|node| node.node_id);

        let mut tunnels = state
            .tunnels
            .iter()
            .map(|(source_node_id, destination_node_id)| CoordinatorTunnelSnapshot {
                source_node_id: *source_node_id,
                destination_node_id: *destination_node_id,
            })
            .collect::<Vec<_>>();
        tunnels.sort_by_key(|tunnel| (tunnel.source_node_id, tunnel.destination_node_id));

        CoordinatorSnapshot { nodes, tunnels }
    }

    async fn recv(&self, id: ConnectionId) -> Result<pb::CoordResponse> {
        let incoming = {
            let state = lock(&self.inner.state);
            state
                .connections
                .get(&id)
                .map(|connection| connection.incoming.clone())
                .ok_or_else(|| Error::Coordination("unknown connection".into()))?
        };
        let mut receiver = incoming.lock().await;
        match receiver.recv().await {
            Some(response) => Ok(response),
            None => Err(Error::Coordination(format!(
                "connection closed: {}",
                self.close_reason(id)
                    .unwrap_or(CloseReason::TransportClosed)
            ))),
        }
    }

    fn try_recv(&self, id: ConnectionId) -> Result<Option<pb::CoordResponse>> {
        let incoming = {
            let state = lock(&self.inner.state);
            state
                .connections
                .get(&id)
                .map(|connection| connection.incoming.clone())
                .ok_or_else(|| Error::Coordination("unknown connection".into()))?
        };
        let mut receiver = incoming.try_lock().map_err(|_| {
            Error::Coordination("another receive is already pending on this connection".into())
        })?;
        match receiver.try_recv() {
            Ok(response) => Ok(Some(response)),
            Err(mpsc::error::TryRecvError::Empty | mpsc::error::TryRecvError::Disconnected) => {
                Ok(None)
            }
        }
    }
}

#[derive(Clone)]
struct UpdateEvent {
    node_id: Uuid,
    node: Option<pb::Node>,
    kind: pb::peer_update::Kind,
    reason: String,
}

#[derive(Clone)]
enum CloseEvent {
    Lost {
        node_id: Uuid,
        connection: ConnectionId,
        node: pb::Node,
        message: String,
    },
    Disconnected {
        node_id: Uuid,
        connection: ConnectionId,
        message: String,
    },
}

impl CloseEvent {
    fn identity(&self) -> (Uuid, ConnectionId) {
        match self {
            Self::Lost {
                node_id,
                connection,
                ..
            }
            | Self::Disconnected {
                node_id,
                connection,
                ..
            } => (*node_id, *connection),
        }
    }

    fn with_message(self, message: String) -> Self {
        match self {
            Self::Lost {
                node_id,
                connection,
                node,
                ..
            } => Self::Lost {
                node_id,
                connection,
                node,
                message,
            },
            Self::Disconnected {
                node_id,
                connection,
                ..
            } => Self::Disconnected {
                node_id,
                connection,
                message,
            },
        }
    }
}

fn lock<T>(mutex: &StdMutex<T>) -> StdMutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn now_unix() -> i64 {
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    i64::try_from(seconds).unwrap_or(i64::MAX)
}

fn timestamp_now() -> prost_types::Timestamp {
    prost_types::Timestamp {
        seconds: now_unix(),
        nanos: 0,
    }
}

fn request(body: pb::coord_request::Msg) -> pb::CoordRequest {
    pb::CoordRequest { msg: Some(body) }
}

fn response(body: pb::coord_response::Msg) -> pb::CoordResponse {
    pb::CoordResponse { msg: Some(body) }
}

fn error_response(message: &str) -> pb::CoordResponse {
    response(pb::coord_response::Msg::Error(message.into()))
}

const REDACTED_ENDPOINT: &str = "[redacted]";
const MAX_ENDPOINT_BYTES: usize = 2_048;
const MAX_ENDPOINT_AUTHORITY_BYTES: usize = 512;
// Keep in sync with SENSITIVE_ENDPOINT_MARKERS in site/src/lib/api/coordinator.ts.
// Scheme validation uses this same list as authority/hostname validation.
const SENSITIVE_ENDPOINT_MARKERS: &[&str] = &[
    "token",
    "secret",
    "nonce",
    "credential",
    "password",
    "passwd",
    "private_key",
    "api_key",
    "key",
    "authorization",
    "cookie",
    "ldv_",
];

/// Reduce an advertised endpoint to a safe debug presentation without
/// touching the stored value used by the dial state machine.
///
/// Direct endpoints must be a literal hostname/IP plus numeric port (IPv6 in
/// brackets). URLs are reduced to `scheme://authority`: all userinfo, path,
/// query, and fragment data is discarded. Schemes and authorities must both be
/// free of credential-looking markers. Anything ambiguous is redacted as a
/// whole rather than risking a credential-bearing fragment.
fn sanitize_endpoint(raw: &str) -> String {
    let endpoint = raw.trim();
    if endpoint.is_empty()
        || endpoint.len() > MAX_ENDPOINT_BYTES
        || endpoint.chars().any(char::is_control)
    {
        return REDACTED_ENDPOINT.to_owned();
    }

    if let Some(scheme_end) = endpoint.find("://") {
        let scheme = &endpoint[..scheme_end];
        if !valid_endpoint_scheme(scheme) {
            return REDACTED_ENDPOINT.to_owned();
        }
        let rest = &endpoint[scheme_end + 3..];
        let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let authority = &rest[..authority_end];
        // The last '@' delimits userinfo in an authority. Removing everything
        // through it also handles a username without a password.
        let host = authority
            .rsplit_once('@')
            .map_or(authority, |(_, host)| host);
        if !valid_endpoint_authority(host, false) {
            return REDACTED_ENDPOINT.to_owned();
        }
        // Deliberately omit the path as well as query/fragment: endpoint paths
        // are not needed for topology diagnosis and may carry opaque tickets.
        return format!("{scheme}://{host}");
    }

    // Non-URL endpoints may still arrive from a malformed or older peer.
    // Drop suffix data and userinfo, then require the direct host:port shape.
    let without_suffix = endpoint.split(['?', '#']).next().unwrap_or_default();
    let host = without_suffix
        .rsplit_once('@')
        .map_or(without_suffix, |(_, host)| host);
    if valid_endpoint_authority(host, true) {
        host.to_owned()
    } else {
        REDACTED_ENDPOINT.to_owned()
    }
}

/// Keep this grammar and marker policy in sync with `validEndpointScheme` and
/// `VALID_ENDPOINT_SCHEME` in site/src/lib/api/coordinator.ts.
fn valid_endpoint_scheme(scheme: &str) -> bool {
    if has_sensitive_endpoint_marker(scheme) {
        return false;
    }
    let mut chars = scheme.chars();
    matches!(chars.next(), Some(first) if first.is_ascii_alphabetic())
        && chars.all(|character| {
            character.is_ascii_alphanumeric() || matches!(character, '+' | '-' | '.')
        })
}

fn valid_endpoint_authority(authority: &str, require_port: bool) -> bool {
    if authority.is_empty() || authority.len() > MAX_ENDPOINT_AUTHORITY_BYTES {
        return false;
    }

    if let Some(bracketed) = authority.strip_prefix('[') {
        let Some(close) = bracketed.find(']') else {
            return false;
        };
        let host = &bracketed[..close];
        let remainder = &bracketed[close + 1..];
        if !valid_endpoint_ipv6(host) {
            return false;
        }
        return match remainder {
            "" => !require_port,
            port => port
                .strip_prefix(':')
                .is_some_and(valid_endpoint_port),
        };
    }

    let (host, port) = match authority.rsplit_once(':') {
        Some((host, port)) => {
            if host.contains(':') {
                return false;
            }
            (host, Some(port))
        }
        None => (authority, None),
    };
    if !valid_endpoint_hostname(host) {
        return false;
    }
    match port {
        Some(port) => valid_endpoint_port(port),
        None => !require_port,
    }
}

fn valid_endpoint_hostname(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 255
        && !has_sensitive_endpoint_marker(host)
        && host.chars().all(|character| {
            character.is_ascii_alphanumeric() || matches!(character, '.' | '_' | '-')
        })
}

fn valid_endpoint_ipv6(host: &str) -> bool {
    if host.len() > 255 || host.contains('%') || has_sensitive_endpoint_marker(host) {
        return false;
    }
    host.parse::<std::net::Ipv6Addr>().is_ok()
}

/// A credential-looking label is ambiguous even when it happens to resemble a
/// valid host:port. Redact it rather than trying to guess which substring is
/// operational data and which is a secret.
fn has_sensitive_endpoint_marker(value: &str) -> bool {
    let lowercase = value.to_ascii_lowercase();
    SENSITIVE_ENDPOINT_MARKERS
        .iter()
        .any(|marker| lowercase.contains(*marker))
}

fn valid_endpoint_port(port: &str) -> bool {
    !port.is_empty()
        && port.bytes().all(|byte| byte.is_ascii_digit())
        && port.parse::<u16>().is_ok()
}

fn empty_node(node_id: Uuid, node_pub: [u8; 32]) -> pb::Node {
    pb::Node {
        node_seq: 0,
        node_pub: node_pub.to_vec(),
        mesh_addr: MeshAddr::from_uuid(node_id).to_string(),
        endpoints: Vec::new(),
        preferred_relay: 0,
        relay_latency_ms: HashMap::new(),
        allow_direct: true,
        as_of: Some(timestamp_now()),
    }
}

fn next_node_seq(state: &mut State, node_id: Uuid) -> u64 {
    let sequence = state.node_seqs.entry(node_id).or_insert(0);
    *sequence = sequence.saturating_add(1);
    *sequence
}

fn connection_outcome(state: &State, id: ConnectionId) -> Result<FrameOutcome> {
    let connection = state
        .connections
        .get(&id)
        .ok_or_else(|| Error::Coordination("unknown connection".into()))?;
    Ok(if connection.closed {
        FrameOutcome::Closed(
            connection
                .close_reason
                .unwrap_or(CloseReason::TransportClosed),
        )
    } else {
        FrameOutcome::Accepted
    })
}

fn authenticated_node(state: &State, id: ConnectionId) -> Result<(Uuid, Vec<u8>)> {
    let connection = state
        .connections
        .get(&id)
        .ok_or_else(|| Error::Coordination("unknown connection".into()))?;
    if connection.closed {
        return Err(Error::Coordination(format!(
            "connection closed: {}",
            connection
                .close_reason
                .unwrap_or(CloseReason::TransportClosed)
        )));
    }
    if !connection.authenticated {
        return Err(Error::Coordination("Hello required".into()));
    }
    let node_id = connection
        .node_id
        .ok_or_else(|| Error::Coordination("Hello required".into()))?;
    let node = state
        .nodes
        .get(&node_id)
        .ok_or_else(|| Error::Coordination("authenticated node is not live".into()))?;
    if node.connection != id || node.status != NodeStatus::Live {
        return Err(Error::Coordination("connection no longer owns node".into()));
    }
    Ok((node_id, node.node.node_pub.clone()))
}

fn parse_node_id(bytes: &[u8]) -> Result<Uuid> {
    if bytes.len() == 16 {
        return Ok(Uuid::from_bytes(
            bytes
                .try_into()
                .map_err(|_| Error::Coordination("bad node id".into()))?,
        ));
    }
    let value = std::str::from_utf8(bytes)
        .map_err(|_| Error::Coordination("ready_for_handshake must contain a UUID".into()))?;
    Uuid::parse_str(value).map_err(|e| Error::Coordination(format!("bad node id: {e}")))
}

fn public_node(node: &pb::Node) -> pb::Node {
    let mut node = node.clone();
    if !node.allow_direct {
        node.endpoints.clear();
    }
    node
}

fn should_receive(
    connection: &ConnectionState,
    tunnels: &HashSet<(Uuid, Uuid)>,
    event: &UpdateEvent,
) -> bool {
    if !connection.authenticated || connection.closed {
        return false;
    }
    let Some(recipient) = connection.node_id else {
        return false;
    };
    recipient != event.node_id
        && (connection.subscriptions.contains(&event.node_id)
            || tunnels.contains(&(recipient, event.node_id))
            || tunnels.contains(&(event.node_id, recipient)))
}

fn should_receive_resumable(
    recipient: Uuid,
    resumable: &Resumable,
    tunnels: &HashSet<(Uuid, Uuid)>,
    event: &UpdateEvent,
) -> bool {
    recipient != event.node_id
        && (resumable.subscriptions.contains(&event.node_id)
            || tunnels.contains(&(recipient, event.node_id))
            || tunnels.contains(&(event.node_id, recipient)))
}

fn incoming_source_updates(state: &State, destination: Uuid) -> Vec<UpdateEvent> {
    let mut sources = state
        .tunnels
        .iter()
        .filter(|(_, dst)| *dst == destination)
        .map(|(source, _)| *source)
        .collect::<Vec<_>>();
    sources.sort_unstable();
    sources
        .into_iter()
        .filter_map(|source| {
            let node = state.nodes.get(&source)?;
            Some(UpdateEvent {
                node_id: source,
                node: Some(node.node.clone()),
                kind: if node.status == NodeStatus::Lost {
                    pb::peer_update::Kind::Lost
                } else {
                    pb::peer_update::Kind::Upsert
                },
                reason: "tunnel".into(),
            })
        })
        .collect()
}

fn append_journal(
    seq: u64,
    journal: &mut VecDeque<pb::PeerUpdate>,
    event: &UpdateEvent,
    epoch: u64,
) -> pb::PeerUpdate {
    let update = pb::PeerUpdate {
        node_id: event.node_id.to_string(),
        node: event.node.as_ref().map(public_node),
        kind: event.kind as i32,
        epoch,
        reason: event.reason.clone(),
        seq,
    };
    if journal.len() >= JOURNAL_LIMIT {
        journal.pop_front();
    }
    journal.push_back(update.clone());
    update
}

fn queue_update_locked(
    state: &mut State,
    id: ConnectionId,
    event: &UpdateEvent,
) -> Option<CloseEvent> {
    let response = {
        let connection = state.connections.get_mut(&id)?;
        if connection.closed || !connection.authenticated {
            return None;
        }
        connection.seq = connection.seq.saturating_add(1);
        let update = append_journal(connection.seq, &mut connection.journal, event, state.epoch);
        response(pb::coord_response::Msg::PeerUpdate(update))
    };
    queue_locked(state, id, response)
}

fn queue_locked(
    state: &mut State,
    id: ConnectionId,
    response: pb::CoordResponse,
) -> Option<CloseEvent> {
    let result = {
        let connection = state.connections.get(&id)?;
        if connection.closed {
            return None;
        }
        connection.outgoing.as_ref()?.try_send(response)
    };
    match result {
        Ok(()) => None,
        Err(mpsc::error::TrySendError::Full(_)) => {
            close_locked(state, id, CloseReason::ResponseOverflow)
        }
        Err(mpsc::error::TrySendError::Closed(_)) => {
            close_locked(state, id, CloseReason::TransportClosed)
        }
    }
}

fn close_locked(state: &mut State, id: ConnectionId, reason: CloseReason) -> Option<CloseEvent> {
    let node_snapshot = state
        .connections
        .get(&id)
        .and_then(|connection| connection.node_id)
        .and_then(|node_id| state.nodes.get(&node_id))
        .map(|node| node.node.clone());
    let (node_id, resumable) = {
        let connection = state.connections.get_mut(&id)?;
        if connection.closed {
            return None;
        }
        if reason == CloseReason::PeerOverwritten
            && let Some(outgoing) = &connection.outgoing
        {
            let _ = outgoing.try_send(error_response(PEER_OVERWRITTEN));
        }
        connection.closed = true;
        connection.close_reason = Some(reason);
        connection.outgoing.take();
        let was_authenticated = connection.authenticated;
        connection.authenticated = false;
        let node_id = connection.node_id;
        let resumable = if was_authenticated
            && matches!(
                reason,
                CloseReason::Lost
                    | CloseReason::ResponseOverflow
                    | CloseReason::RequestOverflow
                    | CloseReason::TransportClosed
            )
            && let Some(node_id) = node_id
            && let Some(node) = node_snapshot
        {
            Resumable::from_connection(connection, node).map(|resumable| (node_id, resumable))
        } else {
            None
        };
        (node_id, resumable)
    };
    let node_id = node_id?;
    if reason == CloseReason::PeerOverwritten {
        return None;
    }
    if state
        .nodes
        .get(&node_id)
        .is_some_and(|node| node.connection != id)
    {
        return None;
    }
    if reason == CloseReason::Disconnected {
        state.resumable.remove(&node_id);
        state.nodes.remove(&node_id);
        return Some(CloseEvent::Disconnected {
            node_id,
            connection: id,
            message: CloseReason::Disconnected.as_str().into(),
        });
    }
    if let Some((_, resumable)) = resumable {
        if let Some(node) = state.nodes.get_mut(&node_id) {
            node.status = NodeStatus::Lost;
        }
        let node = resumable.node.clone();
        state.resumable.insert(node_id, resumable);
        return Some(CloseEvent::Lost {
            node_id,
            connection: id,
            node,
            message: reason.as_str().into(),
        });
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn snapshot_node(endpoints: &[&str]) -> pb::Node {
        pb::Node {
            node_seq: 9,
            node_pub: b"CANARY_NODE_KEY_MATERIAL".to_vec(),
            mesh_addr: "fd7a:115a:0000::CANARY_MESH_ADDRESS".to_owned(),
            endpoints: endpoints
                .iter()
                .map(|endpoint| (*endpoint).to_owned())
                .collect(),
            preferred_relay: 7,
            relay_latency_ms: std::collections::HashMap::from([(7, 12)]),
            allow_direct: true,
            as_of: None,
        }
    }

    // Keep identical to ENDPOINT_REDACTION_FIXTURES in
    // site/src/lib/api/coordinator.test.ts. These common ASCII cases avoid the
    // browser's intentional case/default-port normalization differences.
    const ENDPOINT_REDACTION_FIXTURES: &[(&str, &str)] = &[
        ("  host.example:51820  ", "host.example:51820"),
        (
            "host.example:51820?token=CANARY_QUERY",
            "host.example:51820",
        ),
        (
            "user:CANARY_PASSWORD@host.example:51820#CANARY_FRAGMENT",
            "host.example:51820",
        ),
        (
            "https://user:CANARY_USERINFO@mesh.example:8443/CANARY_PATH?token=CANARY_QUERY#CANARY_FRAGMENT",
            "https://mesh.example:8443",
        ),
        (
            "wss://relay.example/CANARY_PATH?token=CANARY_QUERY#CANARY_FRAGMENT",
            "wss://relay.example",
        ),
        (
            "mesh+v1.2-test://relay.example:8443/CANARY_PATH?token=CANARY_QUERY",
            "mesh+v1.2-test://relay.example:8443",
        ),
        (
            "canary-token://mesh.example/private?token=CANARY_QUERY",
            "[redacted]",
        ),
        (
            "CaNaRy-ToKeN://mesh.example/CANARY_PATH",
            "[redacted]",
        ),
        ("canary-SeCrEt://mesh.example", "[redacted]"),
        ("CANARY-NONCE+v1://mesh.example", "[redacted]"),
        ("canary-credential://mesh.example", "[redacted]"),
        ("canary-password://mesh.example", "[redacted]"),
        ("canary-passwd://mesh.example", "[redacted]"),
        ("canary-private-key://mesh.example", "[redacted]"),
        ("canary-api-key://mesh.example", "[redacted]"),
        ("canary-key://mesh.example", "[redacted]"),
        ("canary-authorization://mesh.example", "[redacted]"),
        ("canary-cookie://mesh.example", "[redacted]"),
        (
            "https://mesh.token.example:8443/CANARY_PATH",
            "[redacted]",
        ),
        ("https://MESH.SECRET.EXAMPLE:8443", "[redacted]"),
        ("CANARY_SESSION_NONCE", "[redacted]"),
        ("CANARY_CREDENTIAL:123", "[redacted]"),
        ("CANARY_KEY:123", "[redacted]"),
        ("[CANARY:TOKEN]:123", "[redacted]"),
        ("[fd7a::1%eth0]:123", "[redacted]"),
        ("host.example:not-a-port", "[redacted]"),
        ("host.example:70000", "[redacted]"),
        ("https://user:pass@/CANARY_PATH", "[redacted]"),
        ("", "[redacted]"),
    ];

    #[test]
    fn sanitized_snapshot_projects_live_lost_nodes_and_authorized_pairs() {
        let coordinator = Coordinator::default();
        let live = Uuid::from_u128(1);
        let lost = Uuid::from_u128(2);
        {
            let mut state = lock(&coordinator.inner.state);
            state.nodes.insert(
                live,
                NodeState {
                    node: snapshot_node(&[
                        "127.0.0.1:51820",
                        "https://alice:CANARY_USERINFO@mesh.example:443/CANARY_PATH?token=CANARY_QUERY#CANARY_FRAGMENT",
                        "agent.example:51820?token=CANARY_QUERY",
                        "alice:CANARY_PASSWORD@agent.example:51820",
                        "CANARY_SESSION_NONCE",
                    ]),
                    connection: ConnectionId(1),
                    destination: false,
                    status: NodeStatus::Live,
                },
            );
            state.nodes.insert(
                lost,
                NodeState {
                    node: snapshot_node(&[
                        "[fd7a:115a:0000::1]:51820",
                        "wss://relay.example/CANARY_PATH?token=CANARY_QUERY",
                        "https://user@mesh.example",
                    ]),
                    connection: ConnectionId(2),
                    destination: true,
                    status: NodeStatus::Lost,
                },
            );
            state.tunnels.insert((lost, live));
            state.tunnels.insert((live, lost));
        }

        let snapshot = coordinator.sanitized_snapshot();
        assert_eq!(snapshot.nodes.len(), 2);
        let live_node = snapshot
            .nodes
            .iter()
            .find(|node| node.node_id == live)
            .expect("live node");
        assert_eq!(live_node.status, CoordinatorNodeStatus::Live);
        assert_eq!(
            live_node.endpoints,
            vec![
                "127.0.0.1:51820".to_owned(),
                "https://mesh.example:443".to_owned(),
                "agent.example:51820".to_owned(),
                "agent.example:51820".to_owned(),
                "[redacted]".to_owned(),
            ]
        );
        let lost_node = snapshot
            .nodes
            .iter()
            .find(|node| node.node_id == lost)
            .expect("lost node");
        assert_eq!(lost_node.status, CoordinatorNodeStatus::Lost);
        assert_eq!(
            lost_node.endpoints,
            vec![
                "[fd7a:115a:0000::1]:51820".to_owned(),
                "wss://relay.example".to_owned(),
                "https://mesh.example".to_owned(),
            ]
        );

        assert_eq!(snapshot.tunnels.len(), 2);
        assert!(snapshot.tunnels.iter().any(|tunnel| {
            tunnel.source_node_id == live && tunnel.destination_node_id == lost
        }));
        assert!(snapshot.tunnels.iter().any(|tunnel| {
            tunnel.source_node_id == lost && tunnel.destination_node_id == live
        }));
        let mut sorted_tunnels = snapshot.tunnels.clone();
        sorted_tunnels.sort_by_key(|tunnel| {
            (tunnel.source_node_id, tunnel.destination_node_id)
        });
        assert_eq!(snapshot.tunnels, sorted_tunnels);

        let rendered = format!("{snapshot:?}");
        assert!(
            !rendered.contains("CANARY"),
            "key material, nonces, credentials, paths, queries, and fragments must not survive"
        );
        assert!(!rendered.contains("node_pub"));
        assert!(!rendered.contains("mesh_addr"));
        assert!(!rendered.contains("relay_latency_ms"));
    }

    #[test]
    fn endpoint_sanitizer_matches_shared_browser_redaction_fixtures() {
        for (index, (raw, expected)) in ENDPOINT_REDACTION_FIXTURES.iter().enumerate() {
            let label = sanitize_endpoint(raw);
            let canary_free = !label.to_ascii_lowercase().contains("canary");
            // Do not include the raw value or label in failure output: either
            // could contain canary material if the sanitizer regresses.
            assert!(
                label == *expected && canary_free,
                "endpoint redaction fixture {index} failed"
            );
        }
    }

    #[test]
    fn endpoint_sanitizer_preserves_spelling_that_browser_url_normalizes() {
        let label = sanitize_endpoint(
            "HTTPS://MESH.EXAMPLE:443/CANARY_PATH?token=CANARY_QUERY#CANARY_FRAGMENT",
        );
        let canary_free = !label.to_ascii_lowercase().contains("canary");
        assert!(
            label == "HTTPS://MESH.EXAMPLE:443" && canary_free,
            "server URL spelling preservation fixture failed"
        );
    }

    #[test]
    fn a_wired_coordinator_can_have_an_available_empty_snapshot() {
        let snapshot = Coordinator::default().sanitized_snapshot();
        assert!(snapshot.nodes.is_empty());
        assert!(snapshot.tunnels.is_empty());
    }
}
