use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use libredev_mesh::Result;
use libredev_mesh::coordinator::{
    AllowAllPolicy, CloseReason, ConnectionHandle, CoordinationPolicy, Coordinator, DenyAllPolicy,
    FrameOutcome, PEER_OVERWRITTEN, REQUEST_BUFFER_LIMIT, RESPONSE_BUFFER_LIMIT, TUNNEL_REFUSED,
};
use libredev_mesh::protocol as pb;
use libredev_mesh::store::{PeerChange, PeerRecord};
use libredev_mesh::{InMemoryStore, Node, PeerStore};
use tokio::sync::{Notify, broadcast};
use uuid::Uuid;

const RECEIVE_TIMEOUT: Duration = Duration::from_secs(5);

fn request(msg: pb::coord_request::Msg) -> pb::CoordRequest {
    pb::CoordRequest { msg: Some(msg) }
}

async fn recv(handle: &ConnectionHandle) -> pb::CoordResponse {
    tokio::time::timeout(RECEIVE_TIMEOUT, handle.recv())
        .await
        .expect("timed out waiting for coordination response")
        .expect("receive coordination response")
}

fn read_update(response: pb::CoordResponse) -> pb::PeerUpdate {
    match response.msg {
        Some(pb::coord_response::Msg::PeerUpdate(update)) => update,
        other => panic!("expected PeerUpdate, got {other:?}"),
    }
}

async fn recv_update(handle: &ConnectionHandle) -> pb::PeerUpdate {
    read_update(recv(handle).await)
}

async fn read_hello(handle: &ConnectionHandle) -> (pb::Init, pb::ResumeToken) {
    let init = match recv(handle).await.msg {
        Some(pb::coord_response::Msg::Init(init)) => init,
        other => panic!("expected Init, got {other:?}"),
    };
    let refreshed = match recv(handle).await.msg {
        Some(pb::coord_response::Msg::Refreshed(token)) => token,
        other => panic!("expected Refreshed, got {other:?}"),
    };
    (init, refreshed)
}

async fn authenticate(
    coordinator: &Coordinator,
    node: &Node,
    destination: bool,
) -> (ConnectionHandle, pb::ResumeToken) {
    let handle = coordinator.connect();
    assert_eq!(
        handle
            .hello(node, None, 0, destination)
            .await
            .expect("Hello"),
        FrameOutcome::Accepted
    );
    let (init, token) = read_hello(&handle).await;
    assert_eq!(init.node_id, node.node_id().to_string());
    assert!(!init.resumed);
    (handle, token)
}

async fn set_subscription(handle: &ConnectionHandle, destination: Uuid, unsubscribe: bool) {
    let subscription = pb::Subscribe {
        node_id: destination.to_string(),
    };
    let msg = if unsubscribe {
        pb::coord_request::Msg::Unsubscribe(subscription)
    } else {
        pb::coord_request::Msg::Subscribe(subscription)
    };
    assert_eq!(
        handle
            .handle_request(request(msg))
            .await
            .expect("subscription request"),
        FrameOutcome::Accepted
    );
}

async fn upsert(
    coordinator: &Coordinator,
    handle: &ConnectionHandle,
    endpoint: &str,
    allow_direct: bool,
) -> pb::Node {
    let node_id = handle.node_id().expect("authenticated node");
    let mut node = coordinator
        .node_snapshot(node_id)
        .await
        .expect("node snapshot");
    node.endpoints = if endpoint.is_empty() {
        Vec::new()
    } else {
        vec![endpoint.into()]
    };
    node.allow_direct = allow_direct;
    assert_eq!(
        handle
            .handle_request(request(pb::coord_request::Msg::UpsertSelf(node)))
            .await
            .expect("UpsertSelf"),
        FrameOutcome::Accepted
    );
    coordinator
        .node_snapshot(node_id)
        .await
        .expect("updated node snapshot")
}

fn assert_no_response(handle: &ConnectionHandle) {
    assert!(
        handle.try_recv().expect("try receive").is_none(),
        "unexpected queued response"
    );
}

#[tokio::test]
async fn hello_rejects_wrong_proof_without_closing_connection() {
    let coordinator = Coordinator::default();
    let node = Node::generate().expect("identity");
    let handle = coordinator.connect();
    let mut hello = node.hello(handle.session_nonce(), None, 0, false);
    hello.node_proof[0] ^= 0x80;

    assert!(
        handle
            .handle_request(request(pb::coord_request::Msg::Hello(hello)))
            .await
            .is_err()
    );
    assert!(!handle.is_closed());
    assert_eq!(handle.node_id(), None);
    assert_no_response(&handle);

    assert_eq!(
        handle
            .hello(&node, None, 0, false)
            .await
            .expect("valid Hello"),
        FrameOutcome::Accepted
    );
    let (init, _) = read_hello(&handle).await;
    assert_eq!(init.node_id, node.node_id().to_string());
}

#[tokio::test]
async fn subscribe_unsubscribe_and_disconnect_are_connection_scoped() {
    let coordinator = Coordinator::with_policy(InMemoryStore::new(), AllowAllPolicy);
    let node_a = Node::generate().expect("identity a");
    let node_b = Node::generate().expect("identity b");
    let destination_node = Node::generate().expect("destination identity");
    let (a, _) = authenticate(&coordinator, &node_a, false).await;
    let (b, _) = authenticate(&coordinator, &node_b, false).await;
    let (destination, _) = authenticate(&coordinator, &destination_node, true).await;

    set_subscription(&a, destination_node.node_id(), false).await;
    assert_eq!(
        recv_update(&a).await.node_id,
        destination_node.node_id().to_string()
    );
    assert_eq!(
        recv_update(&destination).await.node_id,
        node_a.node_id().to_string()
    );
    set_subscription(&b, destination_node.node_id(), false).await;
    assert_eq!(
        recv_update(&b).await.node_id,
        destination_node.node_id().to_string()
    );
    assert_eq!(
        recv_update(&destination).await.node_id,
        node_b.node_id().to_string()
    );
    set_subscription(&b, node_a.node_id(), false).await;
    assert_eq!(recv_update(&b).await.node_id, node_a.node_id().to_string());

    set_subscription(&a, destination_node.node_id(), true).await;
    let updated = upsert(&coordinator, &destination, "127.0.0.1:9001", true).await;
    let delivered = recv_update(&b).await;
    assert_eq!(delivered.node_id, destination_node.node_id().to_string());
    assert_eq!(delivered.node.expect("node").node_seq, updated.node_seq);
    assert_no_response(&a);

    assert_eq!(
        a.handle_request(request(pb::coord_request::Msg::DeleteSelf(
            pb::DeleteSelf {
                reason: "stop".into(),
            }
        )))
        .await
        .expect("DeleteSelf"),
        FrameOutcome::Closed(CloseReason::Disconnected)
    );
    let disconnected = recv_update(&b).await;
    assert_eq!(
        disconnected.kind,
        pb::peer_update::Kind::Disconnected as i32
    );
    assert_eq!(disconnected.node_id, node_a.node_id().to_string());
    assert!(disconnected.node.is_none());
    assert_eq!(a.close_reason(), Some(CloseReason::Disconnected));
    assert!(!b.is_closed());
    assert!(!destination.is_closed());
    assert_eq!(b.node_id(), Some(node_b.node_id()));
    assert!(
        coordinator
            .store()
            .get_node(node_a.node_id())
            .await
            .is_none()
    );
    assert!(
        coordinator
            .store()
            .get_node(node_b.node_id())
            .await
            .is_some()
    );

    upsert(&coordinator, &destination, "127.0.0.1:9002", true).await;
    assert_eq!(
        recv_update(&b).await.node_id,
        destination_node.node_id().to_string()
    );
    assert_no_response(&destination);
}

#[tokio::test]
async fn new_hello_overwrites_only_the_previous_connection_for_that_node() {
    let coordinator = Coordinator::with_policy(InMemoryStore::new(), AllowAllPolicy);
    let node = Node::generate().expect("identity");
    let subscriber_node = Node::generate().expect("subscriber identity");
    let (old, _) = authenticate(&coordinator, &node, false).await;
    let (subscriber, _) = authenticate(&coordinator, &subscriber_node, false).await;
    set_subscription(&subscriber, node.node_id(), false).await;
    assert_eq!(recv_update(&subscriber).await.seq, 1);

    let new = coordinator.connect();
    assert_eq!(
        new.hello(&node, None, 0, false)
            .await
            .expect("replacement Hello"),
        FrameOutcome::Accepted
    );
    let (init, _) = read_hello(&new).await;
    assert!(!init.resumed);
    assert_eq!(old.close_reason(), Some(CloseReason::PeerOverwritten));
    match old
        .try_recv()
        .expect("old response")
        .map(|response| response.msg)
    {
        Some(Some(pb::coord_response::Msg::Error(message))) => {
            assert_eq!(message, PEER_OVERWRITTEN);
        }
        other => panic!("expected peer_overwritten, got {other:?}"),
    }
    assert!(!new.is_closed());
    assert!(!subscriber.is_closed());
    let update = recv_update(&subscriber).await;
    assert_eq!(update.kind, pb::peer_update::Kind::Upsert as i32);
    assert_eq!(update.node_id, node.node_id().to_string());
    assert_eq!(update.node.expect("node").node_seq, 2);
}

#[tokio::test]
async fn node_session_nonce_tracks_the_live_connection() {
    let coordinator = Coordinator::with_policy(InMemoryStore::new(), AllowAllPolicy);
    let node = Node::generate().expect("node identity");
    // Unknown node: no nonce to bind a dial grant to.
    assert_eq!(coordinator.node_session_nonce(node.node_id()), None);
    // A live destination session exposes its nonce in-process (this is the
    // lookup the dial mint uses to session-bind grants; it never travels on
    // the wire).
    let first = [11_u8; 32];
    let handle = coordinator.connect_with_nonce(first);
    assert_eq!(
        handle.hello(&node, None, 0, true).await.expect("hello"),
        FrameOutcome::Accepted
    );
    assert_eq!(coordinator.node_session_nonce(node.node_id()), Some(first));
    // Rejoin (agent reconnect/resume re-attaches with a fresh nonce): the
    // lookup follows the live connection, and a grant bound to the previous
    // session nonce can no longer match it.
    let second = [22_u8; 32];
    let rejoined = coordinator.connect_with_nonce(second);
    assert_eq!(
        rejoined.hello(&node, None, 0, true).await.expect("rejoin"),
        FrameOutcome::Accepted
    );
    assert_eq!(coordinator.node_session_nonce(node.node_id()), Some(second));
    // Disconnect: honest `None` until the next session registers.
    rejoined
        .handle_request(request(pb::coord_request::Msg::DeleteSelf(
            pb::DeleteSelf {
                reason: "stop".into(),
            },
        )))
        .await
        .expect("DeleteSelf");
    assert_eq!(coordinator.node_session_nonce(node.node_id()), None);
}

#[tokio::test]
async fn coordination_policy_trait_defaults_to_deny() {
    let policy = DefaultPolicy;
    let source = Uuid::new_v4();
    let destination = Uuid::new_v4();
    assert!(
        !policy
            .allow_subscribe(source, destination)
            .await
            .expect("deny")
    );
    assert!(
        !policy
            .allow_unsubscribe(source, destination)
            .await
            .expect("deny")
    );
    assert!(
        !policy
            .allow_ready_for_handshake(source, destination)
            .await
            .expect("deny")
    );
}

#[tokio::test]
async fn default_policy_refuses_subscriptions() {
    let coordinator = Coordinator::default();
    let source_node = Node::generate().expect("source identity");
    let destination_node = Node::generate().expect("destination identity");
    let (source, _) = authenticate(&coordinator, &source_node, false).await;
    let (destination, _) = authenticate(&coordinator, &destination_node, true).await;

    set_subscription(&source, destination_node.node_id(), false).await;
    match recv(&source).await.msg {
        Some(pb::coord_response::Msg::Error(message)) => {
            assert_eq!(message, TUNNEL_REFUSED);
        }
        other => panic!("expected default-policy tunnel refusal, got {other:?}"),
    }
    assert_no_response(&destination);
}

#[tokio::test]
async fn policy_refusal_does_not_create_a_tunnel_or_deliver_updates() {
    let coordinator = Coordinator::with_policy(InMemoryStore::new(), DenyAllPolicy);
    let source_node = Node::generate().expect("source identity");
    let destination_node = Node::generate().expect("destination identity");
    let (source, _) = authenticate(&coordinator, &source_node, false).await;
    let (destination, _) = authenticate(&coordinator, &destination_node, true).await;

    set_subscription(&source, destination_node.node_id(), false).await;
    match recv(&source).await.msg {
        Some(pb::coord_response::Msg::Error(message)) => {
            assert_eq!(message, TUNNEL_REFUSED);
        }
        other => panic!("expected tunnel refusal, got {other:?}"),
    }
    assert_no_response(&destination);
    upsert(&coordinator, &destination, "127.0.0.1:9001", true).await;
    assert_no_response(&source);
    assert!(!source.is_closed());
    assert!(!destination.is_closed());
}

#[tokio::test]
async fn subscription_delivery_and_ready_handshake_stay_inside_the_tunnel() {
    let coordinator = Coordinator::with_policy(InMemoryStore::new(), AllowAllPolicy);
    let source_node = Node::generate().expect("source identity");
    let destination_node = Node::generate().expect("destination identity");
    let outsider_node = Node::generate().expect("outsider identity");
    let (source, _) = authenticate(&coordinator, &source_node, false).await;
    let (destination, _) = authenticate(&coordinator, &destination_node, true).await;
    let (outsider, _) = authenticate(&coordinator, &outsider_node, false).await;

    set_subscription(&source, destination_node.node_id(), false).await;
    let initial = recv_update(&source).await;
    assert_eq!(initial.kind, pb::peer_update::Kind::Upsert as i32);
    assert_eq!(initial.node_id, destination_node.node_id().to_string());
    assert_eq!(
        recv_update(&destination).await.node_id,
        source_node.node_id().to_string()
    );
    assert_no_response(&outsider);

    assert_eq!(
        outsider
            .handle_request(request(pb::coord_request::Msg::ReadyForHandshake(
                source_node.node_id().as_bytes().to_vec(),
            )))
            .await
            .expect("outsider ReadyForHandshake"),
        FrameOutcome::Accepted
    );
    let refusal = outsider
        .try_recv()
        .expect("try receive refusal")
        .expect("ready handshake refusal");
    match refusal.msg {
        Some(pb::coord_response::Msg::Error(message)) => {
            assert_eq!(message, TUNNEL_REFUSED);
        }
        other => panic!("expected tunnel refusal, got {other:?}"),
    }
    assert_no_response(&source);

    upsert(&coordinator, &destination, "127.0.0.1:9001", false).await;
    let suppressed = recv_update(&source).await;
    assert_eq!(suppressed.seq, 2);
    let public = suppressed.node.expect("public node");
    assert!(!public.allow_direct);
    assert_eq!(public.endpoints, Vec::<String>::new());
    assert_no_response(&outsider);

    assert_eq!(
        destination
            .handle_request(request(pb::coord_request::Msg::ReadyForHandshake(
                source_node.node_id().as_bytes().to_vec(),
            )))
            .await
            .expect("ReadyForHandshake"),
        FrameOutcome::Accepted
    );
    let ready = recv_update(&source).await;
    assert_eq!(ready.kind, pb::peer_update::Kind::ReadyForHandshake as i32);
    assert_eq!(ready.node_id, destination_node.node_id().to_string());
    assert_eq!(ready.seq, 3);
    assert_eq!(
        ready.node.expect("destination node").endpoints,
        Vec::<String>::new()
    );
    assert_no_response(&outsider);
}

#[tokio::test]
async fn response_overflow_closes_lost_and_preserves_accepted_responses() {
    let coordinator = Coordinator::with_policy(InMemoryStore::new(), AllowAllPolicy);
    let source_node = Node::generate().expect("source identity");
    let destination_node = Node::generate().expect("destination identity");
    let (source, _) = authenticate(&coordinator, &source_node, false).await;
    let (destination, _) = authenticate(&coordinator, &destination_node, false).await;
    set_subscription(&source, destination_node.node_id(), false).await;
    assert_eq!(recv_update(&source).await.seq, 1);

    for index in 0..RESPONSE_BUFFER_LIMIT {
        coordinator
            .send_response(
                source.id(),
                pb::CoordResponse {
                    msg: Some(pb::coord_response::Msg::Error(format!("queued-{index}"))),
                },
            )
            .await
            .expect("queue within response limit");
    }
    assert!(
        coordinator
            .send_response(
                source.id(),
                pb::CoordResponse {
                    msg: Some(pb::coord_response::Msg::Error("overflow".into())),
                },
            )
            .await
            .is_err()
    );
    assert_eq!(source.close_reason(), Some(CloseReason::ResponseOverflow));
    let lost = recv_update(&destination).await;
    assert_eq!(lost.kind, pb::peer_update::Kind::Lost as i32);
    assert_eq!(lost.node_id, source_node.node_id().to_string());
    assert_eq!(lost.reason, CloseReason::ResponseOverflow.as_str());
    assert!(
        coordinator
            .store()
            .get_node(source_node.node_id())
            .await
            .is_some()
    );

    let mut drained = 0;
    while source.try_recv().expect("drain response").is_some() {
        drained += 1;
    }
    assert_eq!(drained, RESPONSE_BUFFER_LIMIT);
}

struct DefaultPolicy;

#[async_trait]
impl CoordinationPolicy for DefaultPolicy {}

#[derive(Clone)]
struct RevocablePolicy {
    allow: Arc<AtomicBool>,
}

#[async_trait]
impl CoordinationPolicy for RevocablePolicy {
    async fn allow_subscribe(&self, _source: Uuid, _destination: Uuid) -> Result<bool> {
        Ok(self.allow.load(Ordering::SeqCst))
    }

    async fn allow_unsubscribe(&self, _source: Uuid, _destination: Uuid) -> Result<bool> {
        Ok(true)
    }
}

struct BlockingPolicy {
    started: Arc<AtomicUsize>,
    all_started: Arc<Notify>,
}

#[async_trait]
impl CoordinationPolicy for BlockingPolicy {
    async fn allow_subscribe(&self, _source: Uuid, _destination: Uuid) -> Result<bool> {
        if self.started.fetch_add(1, Ordering::SeqCst) + 1 == REQUEST_BUFFER_LIMIT {
            self.all_started.notify_one();
        }
        std::future::pending::<Result<bool>>().await
    }
}

#[tokio::test]
async fn request_overflow_closes_the_connection_at_the_inbound_limit() {
    let started = Arc::new(AtomicUsize::new(0));
    let all_started = Arc::new(Notify::new());
    let coordinator = Coordinator::with_policy(
        InMemoryStore::new(),
        BlockingPolicy {
            started: Arc::clone(&started),
            all_started: Arc::clone(&all_started),
        },
    );
    let source_node = Node::generate().expect("source identity");
    let destination_node = Node::generate().expect("destination identity");
    let (source, _) = authenticate(&coordinator, &source_node, false).await;
    let (_destination, _) = authenticate(&coordinator, &destination_node, false).await;

    let mut tasks = Vec::new();
    for _ in 0..REQUEST_BUFFER_LIMIT {
        let handle = source.clone();
        let request = request(pb::coord_request::Msg::Subscribe(pb::Subscribe {
            node_id: destination_node.node_id().to_string(),
        }));
        tasks.push(tokio::spawn(
            async move { handle.handle_request(request).await },
        ));
    }
    tokio::time::timeout(RECEIVE_TIMEOUT, all_started.notified())
        .await
        .expect("all inbound slots occupied");

    let outcome = source
        .handle_request(request(pb::coord_request::Msg::Subscribe(pb::Subscribe {
            node_id: destination_node.node_id().to_string(),
        })))
        .await
        .expect("overflow request");
    assert_eq!(outcome, FrameOutcome::Closed(CloseReason::RequestOverflow));
    assert_eq!(source.close_reason(), Some(CloseReason::RequestOverflow));
    for task in tasks {
        task.abort();
        let _ = task.await;
    }
}

#[tokio::test]
async fn lost_and_disconnected_have_distinct_fanout_and_store_semantics() {
    let coordinator = Coordinator::with_policy(InMemoryStore::new(), AllowAllPolicy);
    let subscriber_node = Node::generate().expect("subscriber identity");
    let lost_node = Node::generate().expect("lost identity");
    let gone_node = Node::generate().expect("disconnected identity");
    let (subscriber, _) = authenticate(&coordinator, &subscriber_node, false).await;
    let (lost, _) = authenticate(&coordinator, &lost_node, false).await;
    let (gone, _) = authenticate(&coordinator, &gone_node, false).await;
    set_subscription(&subscriber, lost_node.node_id(), false).await;
    assert_eq!(recv_update(&subscriber).await.seq, 1);
    set_subscription(&subscriber, gone_node.node_id(), false).await;
    assert_eq!(recv_update(&subscriber).await.seq, 2);

    lost.close().await.expect("mark LOST");
    let lost_update = recv_update(&subscriber).await;
    assert_eq!(lost_update.kind, pb::peer_update::Kind::Lost as i32);
    assert_eq!(lost_update.node_id, lost_node.node_id().to_string());
    assert!(lost_update.node.is_some());
    assert_eq!(lost_update.seq, 3);
    assert!(
        coordinator
            .store()
            .get_node(lost_node.node_id())
            .await
            .is_some()
    );

    assert_eq!(
        gone.handle_request(request(pb::coord_request::Msg::DeleteSelf(
            pb::DeleteSelf {
                reason: "goodbye".into(),
            }
        )))
        .await
        .expect("DeleteSelf"),
        FrameOutcome::Closed(CloseReason::Disconnected)
    );
    let gone_update = recv_update(&subscriber).await;
    assert_eq!(gone_update.kind, pb::peer_update::Kind::Disconnected as i32);
    assert_eq!(gone_update.node_id, gone_node.node_id().to_string());
    assert!(gone_update.node.is_none());
    assert_eq!(gone_update.reason, "goodbye");
    assert_eq!(gone_update.seq, 4);
    assert!(
        coordinator
            .store()
            .get_node(gone_node.node_id())
            .await
            .is_none()
    );
}

#[tokio::test]
async fn resume_replays_journal_refreshes_and_falls_back_to_full_hello() {
    let coordinator = Coordinator::with_policy(InMemoryStore::new(), AllowAllPolicy);
    let node_a = Node::generate().expect("identity a");
    let node_b = Node::generate().expect("identity b");
    let (a, _) = authenticate(&coordinator, &node_a, false).await;
    let (b, token_b) = authenticate(&coordinator, &node_b, false).await;
    set_subscription(&b, node_a.node_id(), false).await;
    assert_eq!(recv_update(&b).await.seq, 1);

    b.close().await.expect("mark B lost");
    assert_eq!(
        recv_update(&a).await.kind,
        pb::peer_update::Kind::Lost as i32
    );
    let updated_a = upsert(&coordinator, &a, "127.0.0.1:9001", true).await;

    let resumed = coordinator.connect();
    assert_eq!(
        resumed
            .hello(&node_b, Some(token_b.token.clone()), 1, false)
            .await
            .expect("resume Hello"),
        FrameOutcome::Accepted
    );
    let (init, refreshed) = read_hello(&resumed).await;
    assert!(init.resumed);
    assert_eq!(refreshed.token, token_b.token);
    let replay = recv_update(&resumed).await;
    assert_eq!(replay.seq, 2);
    assert_eq!(replay.node_id, node_a.node_id().to_string());
    assert_eq!(replay.node.expect("node").node_seq, updated_a.node_seq);

    assert_eq!(
        resumed
            .handle_request(request(pb::coord_request::Msg::Resume(pb::ResumeRefresh {
                resume_token: token_b.token.clone(),
                last_seq: 3,
            })))
            .await
            .expect("future replay cursor is rejected without a transport error"),
        FrameOutcome::ReauthRequired
    );
    assert!(!resumed.is_closed());
    assert_no_response(&resumed);

    assert_eq!(
        resumed
            .handle_request(request(pb::coord_request::Msg::Resume(pb::ResumeRefresh {
                resume_token: token_b.token.clone(),
                last_seq: 2,
            })))
            .await
            .expect("ResumeRefresh"),
        FrameOutcome::Accepted
    );
    match recv(&resumed).await.msg {
        Some(pb::coord_response::Msg::Refreshed(token)) => {
            assert_eq!(token.token, token_b.token);
        }
        other => panic!("expected Refreshed, got {other:?}"),
    }
    upsert(&coordinator, &a, "127.0.0.1:9002", true).await;
    assert_eq!(recv_update(&resumed).await.seq, 3);

    let node_c = Node::generate().expect("identity c");
    let fallback = coordinator.connect();
    assert_eq!(
        fallback
            .hello(&node_c, Some("not-a-jwt".into()), 0, false)
            .await
            .expect("rejected resume"),
        FrameOutcome::ReauthRequired
    );
    assert!(!fallback.is_closed());
    assert_eq!(fallback.node_id(), None);
    assert_no_response(&fallback);
    assert_eq!(
        fallback
            .hello(&node_c, None, 0, false)
            .await
            .expect("full Hello"),
        FrameOutcome::Accepted
    );
    let (init, _) = read_hello(&fallback).await;
    assert!(!init.resumed);
}

#[tokio::test]
async fn resume_rechecks_subscription_policy_instead_of_inheriting_access() {
    let allow = Arc::new(AtomicBool::new(true));
    let coordinator = Coordinator::with_policy(
        InMemoryStore::new(),
        RevocablePolicy {
            allow: Arc::clone(&allow),
        },
    );
    let node_a = Node::generate().expect("identity a");
    let node_b = Node::generate().expect("identity b");
    let (a, _) = authenticate(&coordinator, &node_a, false).await;
    let (b, token_b) = authenticate(&coordinator, &node_b, false).await;
    set_subscription(&b, node_a.node_id(), false).await;
    assert_eq!(recv_update(&b).await.seq, 1);
    b.close().await.expect("mark B lost");
    let _ = recv_update(&a).await;

    allow.store(false, Ordering::SeqCst);
    let resumed = coordinator.connect();
    assert_eq!(
        resumed
            .hello(&node_b, Some(token_b.token.clone()), 1, false)
            .await
            .expect("resume policy check"),
        FrameOutcome::ReauthRequired,
        "revoked subscription access must not be restored"
    );
    assert_no_response(&resumed);

    // A full Hello is safe but receives no inherited subscription; a fresh
    // request is checked against the now-denying policy again.
    assert_eq!(
        resumed
            .hello(&node_b, None, 0, false)
            .await
            .expect("full Hello"),
        FrameOutcome::Accepted
    );
    let (init, _) = read_hello(&resumed).await;
    assert!(!init.resumed);
    set_subscription(&resumed, node_a.node_id(), false).await;
    match recv(&resumed).await.msg {
        Some(pb::coord_response::Msg::Error(message)) => {
            assert_eq!(message, TUNNEL_REFUSED);
        }
        other => panic!("expected fresh subscription refusal, got {other:?}"),
    }
}

#[tokio::test]
async fn resume_rechecks_incoming_destination_tunnels() {
    let allow = Arc::new(AtomicBool::new(true));
    let coordinator = Coordinator::with_policy(
        InMemoryStore::new(),
        RevocablePolicy {
            allow: Arc::clone(&allow),
        },
    );
    let source_node = Node::generate().expect("source identity");
    let destination_node = Node::generate().expect("destination identity");
    let (source, _) = authenticate(&coordinator, &source_node, false).await;
    let (destination, destination_token) =
        authenticate(&coordinator, &destination_node, true).await;
    set_subscription(&source, destination_node.node_id(), false).await;
    let _ = recv_update(&source).await;
    let _ = recv_update(&destination).await;
    destination.close().await.expect("mark destination lost");
    let _ = recv_update(&source).await;

    allow.store(false, Ordering::SeqCst);
    let resumed = coordinator.connect();
    assert_eq!(
        resumed
            .hello(
                &destination_node,
                Some(destination_token.token.clone()),
                0,
                true,
            )
            .await
            .expect("incoming tunnel policy check"),
        FrameOutcome::ReauthRequired,
        "a destination must not inherit a revoked incoming tunnel"
    );
    assert_eq!(
        resumed
            .hello(&destination_node, None, 0, true)
            .await
            .expect("full destination Hello"),
        FrameOutcome::Accepted
    );
    let _ = read_hello(&resumed).await;

    // Even when policy later allows the pair again, the old tunnel is gone;
    // a fresh subscription is required instead of replaying inherited access.
    allow.store(true, Ordering::SeqCst);
    let _ = upsert(&coordinator, &source, "127.0.0.1:9001", true).await;
    assert_no_response(&resumed);
}

#[tokio::test]
async fn resume_rejects_a_changed_identity_without_destroying_saved_state() {
    let coordinator = Coordinator::with_policy(InMemoryStore::new(), AllowAllPolicy);
    let original = Node::generate().expect("original identity");
    let (original_connection, token) = authenticate(&coordinator, &original, false).await;
    original_connection
        .close()
        .await
        .expect("mark original lost");

    let changed = Node::generate_for(original.node_id()).expect("changed identity");
    let connection = coordinator.connect();
    assert_eq!(
        connection
            .hello(&changed, Some(token.token.clone()), 0, false)
            .await
            .expect("changed identity resume"),
        FrameOutcome::ReauthRequired
    );
    assert!(!connection.is_closed());
    assert_no_response(&connection);

    assert_eq!(
        connection
            .hello(&original, Some(token.token), 0, false)
            .await
            .expect("original identity resume"),
        FrameOutcome::Accepted
    );
    let (init, _) = read_hello(&connection).await;
    assert!(init.resumed);
}

#[derive(Clone)]
struct BlockingStore {
    inner: InMemoryStore,
    blocked_node: Uuid,
    block_next_put: Arc<AtomicBool>,
    put_started: Arc<Notify>,
    release_put: Arc<Notify>,
}

impl BlockingStore {
    fn new(blocked_node: Uuid) -> Self {
        Self {
            inner: InMemoryStore::new(),
            blocked_node,
            block_next_put: Arc::new(AtomicBool::new(true)),
            put_started: Arc::new(Notify::new()),
            release_put: Arc::new(Notify::new()),
        }
    }
}

#[async_trait]
impl PeerStore for BlockingStore {
    async fn put(&self, record: PeerRecord) {
        self.inner.put(record).await;
    }

    async fn get(&self, node_id: Uuid) -> Option<PeerRecord> {
        self.inner.get(node_id).await
    }

    async fn remove(&self, node_id: Uuid) -> Option<PeerRecord> {
        self.inner.remove(node_id).await
    }

    async fn list(&self) -> Vec<PeerRecord> {
        self.inner.list().await
    }

    fn subscribe(&self) -> broadcast::Receiver<PeerChange> {
        self.inner.subscribe()
    }

    async fn put_node(&self, node_id: Uuid, node: pb::Node) {
        if node_id == self.blocked_node && self.block_next_put.swap(false, Ordering::SeqCst) {
            self.put_started.notify_one();
            self.release_put.notified().await;
        }
        self.inner.put_node(node_id, node).await;
    }

    async fn get_node(&self, node_id: Uuid) -> Option<pb::Node> {
        self.inner.get_node(node_id).await
    }

    async fn remove_node(&self, node_id: Uuid) -> Option<pb::Node> {
        self.inner.remove_node(node_id).await
    }

    async fn list_nodes(&self) -> Vec<pb::Node> {
        self.inner.list_nodes().await
    }
}

#[tokio::test]
async fn hello_and_delete_self_commit_store_and_fanout_in_order() {
    let node = Node::generate().expect("identity");
    let store = BlockingStore::new(node.node_id());
    let coordinator = Coordinator::with_policy(store.clone(), AllowAllPolicy);
    let subscriber_node = Node::generate().expect("subscriber identity");
    let (subscriber, _) = authenticate(&coordinator, &subscriber_node, false).await;
    set_subscription(&subscriber, node.node_id(), false).await;
    assert_no_response(&subscriber);

    let connection = coordinator.connect();
    let hello_connection = connection.clone();
    let hello_node = node.clone();
    let hello_task =
        tokio::spawn(async move { hello_connection.hello(&hello_node, None, 0, false).await });
    tokio::time::timeout(RECEIVE_TIMEOUT, store.put_started.notified())
        .await
        .expect("Hello reached the store");

    let delete_connection = connection.clone();
    let delete_task = tokio::spawn(async move {
        delete_connection
            .handle_request(request(pb::coord_request::Msg::DeleteSelf(
                pb::DeleteSelf {
                    reason: "stop".into(),
                },
            )))
            .await
    });
    tokio::time::timeout(RECEIVE_TIMEOUT, async {
        while connection.close_reason() != Some(CloseReason::Disconnected) {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("DeleteSelf closed the connection");

    store.release_put.notify_one();
    let delete_outcome = tokio::time::timeout(RECEIVE_TIMEOUT, delete_task)
        .await
        .expect("DeleteSelf completion")
        .expect("DeleteSelf task")
        .expect("DeleteSelf request");
    assert_eq!(
        delete_outcome,
        FrameOutcome::Closed(CloseReason::Disconnected)
    );
    let hello_outcome = tokio::time::timeout(RECEIVE_TIMEOUT, hello_task)
        .await
        .expect("Hello completion")
        .expect("Hello task")
        .expect("Hello request");
    assert_eq!(hello_outcome, FrameOutcome::Accepted);

    let first = recv_update(&subscriber).await;
    let second = recv_update(&subscriber).await;
    assert_eq!(first.kind, pb::peer_update::Kind::Upsert as i32);
    assert_eq!(first.node_id, node.node_id().to_string());
    assert_eq!(second.kind, pb::peer_update::Kind::Disconnected as i32);
    assert_eq!(second.node_id, node.node_id().to_string());
    assert!(
        coordinator.store().get_node(node.node_id()).await.is_none(),
        "a completed Hello must not resurrect a disconnected node"
    );
    assert_no_response(&subscriber);
}
