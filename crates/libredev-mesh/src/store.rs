//! Peer storage for coordination state and its in-memory implementation.

use std::collections::HashMap;
use std::net::{Ipv6Addr, SocketAddr};
use std::str::FromStr as _;
use std::sync::Arc;

use async_trait::async_trait;
use tokio::sync::{RwLock, broadcast};
use uuid::Uuid;

use crate::identity::PublicKey;
use crate::proto::libredev::mesh::v1 as pb;
use crate::transport::TransportKind;
use crate::ula::{MeshAddr, is_legacy_mesh_addr, ula_from_uuid};

/// A compatibility view of a peer used by the data plane and existing stores.
#[derive(Debug, Clone)]
pub struct PeerRecord {
    pub node_id: Uuid,
    pub public_key: PublicKey,
    pub ula: Ipv6Addr,
    /// Ordered by preference; populated from coordination plus netcheck.
    pub endpoints: Vec<SocketAddr>,
    pub transport: TransportKind,
    /// Unix seconds of the last coordination heartbeat.
    pub last_seen_unix: u64,
}

impl PeerRecord {
    #[must_use]
    pub fn from_node(node_id: Uuid, node: &pb::Node) -> Self {
        let public_key = node
            .node_pub
            .as_slice()
            .try_into()
            .map_or_else(|_| PublicKey([0; 32]), PublicKey);
        // Rows written before C07 (/64-per-node rebase) carry a stale
        // zero-subnet address for this node; the derivation is the
        // authority, so re-derive instead of routing to the old address.
        let ula = MeshAddr::from_str(&node.mesh_addr)
            .ok()
            .filter(|addr| !is_legacy_mesh_addr(addr.ipv6(), node_id))
            .map_or_else(|| ula_from_uuid(node_id), MeshAddr::ipv6);
        let endpoints = node
            .endpoints
            .iter()
            .filter_map(|endpoint| endpoint.parse().ok())
            .collect();
        let transport = if node.preferred_relay == 0 {
            TransportKind::Direct
        } else {
            TransportKind::Relay
        };
        let last_seen_unix = node.as_of.as_ref().map_or_default(|timestamp| {
            u64::try_from(timestamp.seconds.max(0)).unwrap_or_default()
        });
        Self {
            node_id,
            public_key,
            ula,
            endpoints,
            transport,
            last_seen_unix,
        }
    }

    #[must_use]
    pub fn to_node(&self) -> pb::Node {
        pb::Node {
            node_seq: 0,
            node_pub: self.public_key.as_bytes().to_vec(),
            mesh_addr: MeshAddr::from_ipv6(self.ula)
                .map_or_else(|_| format!("{}/128", self.ula), |addr| addr.to_string()),
            endpoints: self.endpoints.iter().map(ToString::to_string).collect(),
            preferred_relay: i32::from(self.transport == TransportKind::Relay),
            relay_latency_ms: HashMap::new(),
            allow_direct: true,
            as_of: Some(prost_types::Timestamp {
                seconds: i64::try_from(self.last_seen_unix).unwrap_or(i64::MAX),
                nanos: 0,
            }),
        }
    }
}

/// Change notification emitted on every store mutation.
#[derive(Debug, Clone)]
pub struct PeerChange {
    pub node_id: Uuid,
    /// `None` when the peer was removed.
    pub record: Option<PeerRecord>,
}

/// Storage for known peers. Wire methods retain the complete protocol node;
/// record methods remain available to data-plane users.
#[async_trait]
pub trait PeerStore: Send + Sync + 'static {
    async fn put(&self, record: PeerRecord);
    async fn get(&self, node_id: Uuid) -> Option<PeerRecord>;
    async fn remove(&self, node_id: Uuid) -> Option<PeerRecord>;
    async fn list(&self) -> Vec<PeerRecord>;
    fn subscribe(&self) -> broadcast::Receiver<PeerChange>;

    async fn put_node(&self, node_id: Uuid, node: pb::Node) {
        self.put(PeerRecord::from_node(node_id, &node)).await;
    }

    async fn get_node(&self, node_id: Uuid) -> Option<pb::Node> {
        self.get(node_id).await.map(|record| record.to_node())
    }

    async fn remove_node(&self, node_id: Uuid) -> Option<pb::Node> {
        self.remove(node_id).await.map(|record| record.to_node())
    }

    async fn list_nodes(&self) -> Vec<pb::Node> {
        self.list().await.iter().map(PeerRecord::to_node).collect()
    }
}

/// Task-free `PeerStore` backed by a map; shared clones see one state.
#[derive(Clone)]
pub struct InMemoryStore {
    inner: Arc<RwLock<HashMap<Uuid, pb::Node>>>,
    tx: broadcast::Sender<PeerChange>,
}

impl Default for InMemoryStore {
    fn default() -> Self {
        Self::new()
    }
}

impl InMemoryStore {
    #[must_use]
    pub fn new() -> Self {
        let (tx, _) = broadcast::channel(64);
        Self {
            inner: Arc::new(RwLock::new(HashMap::new())),
            tx,
        }
    }
}

#[async_trait]
impl PeerStore for InMemoryStore {
    async fn put(&self, record: PeerRecord) {
        self.put_node(record.node_id, record.to_node()).await;
    }

    async fn get(&self, node_id: Uuid) -> Option<PeerRecord> {
        self.get_node(node_id)
            .await
            .map(|node| PeerRecord::from_node(node_id, &node))
    }

    async fn remove(&self, node_id: Uuid) -> Option<PeerRecord> {
        self.remove_node(node_id)
            .await
            .map(|node| PeerRecord::from_node(node_id, &node))
    }

    async fn list(&self) -> Vec<PeerRecord> {
        self.inner
            .read()
            .await
            .iter()
            .map(|(node_id, node)| PeerRecord::from_node(*node_id, node))
            .collect()
    }

    fn subscribe(&self) -> broadcast::Receiver<PeerChange> {
        self.tx.subscribe()
    }

    async fn put_node(&self, node_id: Uuid, node: pb::Node) {
        let record = PeerRecord::from_node(node_id, &node);
        self.inner.write().await.insert(node_id, node);
        let _ = self.tx.send(PeerChange {
            node_id,
            record: Some(record),
        });
    }

    async fn get_node(&self, node_id: Uuid) -> Option<pb::Node> {
        self.inner.read().await.get(&node_id).cloned()
    }

    async fn remove_node(&self, node_id: Uuid) -> Option<pb::Node> {
        let old = self.inner.write().await.remove(&node_id);
        if old.is_some() {
            let _ = self.tx.send(PeerChange {
                node_id,
                record: None,
            });
        }
        old
    }

    async fn list_nodes(&self) -> Vec<pb::Node> {
        self.inner.read().await.values().cloned().collect()
    }
}

#[async_trait]
impl<T> PeerStore for Arc<T>
where
    T: PeerStore + ?Sized,
{
    async fn put(&self, record: PeerRecord) {
        (**self).put(record).await;
    }

    async fn get(&self, node_id: Uuid) -> Option<PeerRecord> {
        (**self).get(node_id).await
    }

    async fn remove(&self, node_id: Uuid) -> Option<PeerRecord> {
        (**self).remove(node_id).await
    }

    async fn list(&self) -> Vec<PeerRecord> {
        (**self).list().await
    }

    fn subscribe(&self) -> broadcast::Receiver<PeerChange> {
        (**self).subscribe()
    }

    async fn put_node(&self, node_id: Uuid, node: pb::Node) {
        (**self).put_node(node_id, node).await;
    }

    async fn get_node(&self, node_id: Uuid) -> Option<pb::Node> {
        (**self).get_node(node_id).await
    }

    async fn remove_node(&self, node_id: Uuid) -> Option<pb::Node> {
        (**self).remove_node(node_id).await
    }

    async fn list_nodes(&self) -> Vec<pb::Node> {
        (**self).list_nodes().await
    }
}
