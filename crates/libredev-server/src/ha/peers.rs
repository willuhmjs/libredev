//! Postgres-backed mesh peer store (spec 08 multi-replica store, spec 21
//! §2.6, `mesh_peer_state` in migration 0039).
//!
//! [`libredev_mesh::store::InMemoryStore`] keeps peers in the process, so
//! when the coordinator replica dies the next leader starts empty until
//! every agent re-registers, and a peer registered through replica A is
//! invisible to replica B. This store keeps the authoritative rows in
//! shared Postgres (the coordinator writes only while it is the leader, so
//! writes are serialized) plus a local mirror kept fresh by LISTEN
//! notifications on `libredev_mesh_peer_state`, preserving the store's
//! change-subscription contract for the coordinator's data plane.
//!
//! Consistency is deliberately eventual for mirrors (the leader's own
//! writes are read-your-writes through the mirror update before returning):
//! a dropped notify costs a peer's next coordination heartbeat (agents
//! heartbeat continuously), and every LISTEN reconnect does a full resync.
//! sqlx stays out of `libredev-mesh`: the server crate adapts the trait.

use std::collections::HashMap;
use std::str::FromStr as _;
use std::sync::Arc;

use async_trait::async_trait;
use sqlx::PgPool;
use tokio::sync::{RwLock, broadcast};
use uuid::Uuid;

use libredev_mesh::identity::PublicKey;
use libredev_mesh::store::{PeerChange, PeerRecord, PeerStore};
use libredev_mesh::transport::TransportKind;

/// NOTIFY channel carrying store mutations for mirror freshness.
pub const PEERS_CHANNEL: &str = "libredev_mesh_peer_state";

/// Shared mesh peer registry.
pub struct PgPeerStore {
    pool: PgPool,
    mirror: Arc<RwLock<HashMap<Uuid, PeerRecord>>>,
    changes: broadcast::Sender<PeerChange>,
}

impl std::fmt::Debug for PgPeerStore {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("PgPeerStore")
            .finish_non_exhaustive()
    }
}

impl PgPeerStore {
    /// Build the store and hydrate the mirror from the durable rows, so a
    /// newly elected leader rehydrates the peer set (the failover property
    /// this store exists for). Also starts the notify supervisor.
    ///
    /// # Errors
    ///
    /// Propagates the hydration read failure (unreachable table, missing
    /// migration) so the caller can fall back to an in-memory store.
    pub async fn connect(pool: PgPool) -> Result<Self, sqlx::Error> {
        let (changes, _) = broadcast::channel(1024);
        let store = Self {
            pool: pool.clone(),
            mirror: Arc::new(RwLock::new(HashMap::new())),
            changes,
        };
        let initial = select_all(&pool).await?;
        {
            let mut guard = store.mirror.write().await;
            for record in initial {
                guard.insert(record.node_id, record);
            }
        }
        spawn_notify_supervisor(store.clone_handle());
        Ok(store)
    }

    fn clone_handle(&self) -> StoreHandle {
        StoreHandle {
            pool: self.pool.clone(),
            mirror: Arc::clone(&self.mirror),
            changes: self.changes.clone(),
        }
    }
}

#[async_trait]
impl PeerStore for PgPeerStore {
    async fn put(&self, record: PeerRecord) {
        let node_id = record.node_id;
        if let Err(error) = upsert(&self.pool, &record).await {
            tracing::warn!(%error, %node_id, "mesh peer store: durable write failed");
            return;
        }
        self.mirror_apply(PeerChange {
            node_id,
            record: Some(record),
        })
        .await;
        let _ = notify(&self.pool, &node_id.to_string()).await;
    }

    async fn get(&self, node_id: Uuid) -> Option<PeerRecord> {
        self.mirror.read().await.get(&node_id).cloned()
    }

    async fn remove(&self, node_id: Uuid) -> Option<PeerRecord> {
        let previous = delete(&self.pool, node_id).await.ok().flatten();
        self.mirror_apply(PeerChange {
            node_id,
            record: None,
        })
        .await;
        let _ = notify(&self.pool, &format!("!{node_id}")).await;
        previous
    }

    async fn list(&self) -> Vec<PeerRecord> {
        self.mirror
            .read()
            .await
            .values()
            .cloned()
            .collect::<Vec<_>>()
    }

    fn subscribe(&self) -> broadcast::Receiver<PeerChange> {
        self.changes.subscribe()
    }
}

impl PgPeerStore {
    async fn mirror_apply(&self, change: PeerChange) {
        let mut guard = self.mirror.write().await;
        match &change.record {
            Some(record) => {
                guard.insert(record.node_id, record.clone());
            }
            None => {
                guard.remove(&change.node_id);
            }
        }
        drop(guard);
        let _ = self.changes.send(change);
    }
}

/// LISTEN half of the store (kept out of `PgPeerStore` so the store itself
/// stays `Clone`-free and shareable behind `Arc`).
#[derive(Clone)]
struct StoreHandle {
    pool: PgPool,
    mirror: Arc<RwLock<HashMap<Uuid, PeerRecord>>>,
    changes: broadcast::Sender<PeerChange>,
}

impl StoreHandle {
    async fn apply(&self, change: PeerChange) {
        let mut guard = self.mirror.write().await;
        match &change.record {
            Some(record) => {
                guard.insert(record.node_id, record.clone());
            }
            None => {
                guard.remove(&change.node_id);
            }
        }
        drop(guard);
        let _ = self.changes.send(change);
    }
}

fn spawn_notify_supervisor(handle: StoreHandle) {
    tokio::spawn(async move {
        let mut backoff = std::time::Duration::from_millis(200);
        loop {
            match listen_once(&handle).await {
                Ok(()) => backoff = std::time::Duration::from_millis(200),
                Err(error) => {
                    tracing::warn!(
                        %error,
                        "mesh peer store: notify listener failed; resyncing with backoff"
                    );
                    tokio::time::sleep(backoff).await;
                    backoff = (backoff * 2).min(std::time::Duration::from_secs(30));
                }
            }
        }
    });
}

async fn listen_once(handle: &StoreHandle) -> Result<(), sqlx::Error> {
    let mut listener = sqlx::postgres::PgListener::connect_with(&handle.pool).await?;
    listener.listen(PEERS_CHANNEL).await?;
    // Full resync on every (re)connect closes missed-notify gaps.
    for record in select_all(&handle.pool).await? {
        handle
            .apply(PeerChange {
                node_id: record.node_id,
                record: Some(record),
            })
            .await;
    }
    loop {
        let notification = listener.recv().await?;
        let payload = notification.payload();
        if let Some(node_id) = payload.strip_prefix('!') {
            if let Ok(node_id) = Uuid::parse_str(node_id) {
                handle
                    .apply(PeerChange {
                        node_id,
                        record: None,
                    })
                    .await;
            }
            continue;
        }
        if let Ok(node_id) = Uuid::parse_str(payload) {
            if let Ok(Some(record)) = select_one(&handle.pool, node_id).await {
                handle
                    .apply(PeerChange {
                        node_id,
                        record: Some(record),
                    })
                    .await;
            } else {
                // Row gone between notify and read: treat as removal.
                handle
                    .apply(PeerChange {
                        node_id,
                        record: None,
                    })
                    .await;
            }
        }
    }
}

/// The durable rows (`mesh_peer_state`) as peer records.
pub async fn select_all(pool: &PgPool) -> Result<Vec<PeerRecord>, sqlx::Error> {
    let rows = sqlx::query_as::<_, PeerRow>(
        "SELECT node_id, public_key, mesh_addr, endpoints, transport,
         EXTRACT(EPOCH FROM last_seen_at)::bigint AS last_seen_epoch
         FROM mesh_peer_state",
    )
    .fetch_all(pool)
    .await?;
    Ok(rows.into_iter().filter_map(PeerRow::into_record).collect())
}

async fn select_one(pool: &PgPool, node_id: Uuid) -> Result<Option<PeerRecord>, sqlx::Error> {
    let row = sqlx::query_as::<_, PeerRow>(
        "SELECT node_id, public_key, mesh_addr, endpoints, transport,
         EXTRACT(EPOCH FROM last_seen_at)::bigint AS last_seen_epoch
         FROM mesh_peer_state WHERE node_id = $1",
    )
    .bind(node_id)
    .fetch_optional(pool)
    .await?;
    Ok(row.and_then(PeerRow::into_record))
}

async fn upsert(pool: &PgPool, record: &PeerRecord) -> Result<(), sqlx::Error> {
    let node = record.to_node();
    sqlx::query(
        "INSERT INTO mesh_peer_state (node_id, public_key, mesh_addr, endpoints, transport, last_seen_at, updated_at)
         VALUES ($1, $2, $3, $4, $5, to_timestamp($6), now())
         ON CONFLICT (node_id) DO UPDATE
           SET public_key = EXCLUDED.public_key,
               mesh_addr = EXCLUDED.mesh_addr,
               endpoints = EXCLUDED.endpoints,
               transport = EXCLUDED.transport,
               last_seen_at = EXCLUDED.last_seen_at,
               updated_at = now()",
    )
    .bind(record.node_id)
    .bind(record.public_key.as_bytes().as_slice())
    .bind(&node.mesh_addr)
    .bind(&node.endpoints)
    .bind(if record.transport == TransportKind::Relay {
        "relay"
    } else {
        "direct"
    })
    .bind(i64::try_from(record.last_seen_unix).unwrap_or(0))
    .execute(pool)
    .await
    .map(|_| ())
}

async fn delete(pool: &PgPool, node_id: Uuid) -> Result<Option<PeerRecord>, sqlx::Error> {
    // Read-then-delete: no data-plane path depends on atomic
    // read-and-remove (only the leader removes), and this keeps the SQL
    // portable without a CTE.
    let previous = select_one(pool, node_id).await?;
    sqlx::query("DELETE FROM mesh_peer_state WHERE node_id = $1")
        .bind(node_id)
        .execute(pool)
        .await?;
    Ok(previous)
}

async fn notify(pool: &PgPool, payload: &str) -> Result<(), sqlx::Error> {
    sqlx::query("SELECT pg_notify($1, $2)")
        .bind(PEERS_CHANNEL)
        .bind(payload)
        .execute(pool)
        .await
        .map(|_| ())
}

#[derive(sqlx::FromRow)]
struct PeerRow {
    node_id: Uuid,
    public_key: Vec<u8>,
    mesh_addr: String,
    endpoints: Vec<String>,
    transport: String,
    last_seen_epoch: i64,
}

impl PeerRow {
    fn into_record(self) -> Option<PeerRecord> {
        let public_key: [u8; 32] = self.public_key.try_into().ok()?;
        let record = PeerRecord {
            node_id: self.node_id,
            public_key: PublicKey(public_key),
            ula: libredev_mesh::ula::ula_from_uuid(self.node_id),
            endpoints: self
                .endpoints
                .iter()
                .filter_map(|endpoint| endpoint.parse().ok())
                .collect(),
            transport: if self.transport == "relay" {
                TransportKind::Relay
            } else {
                TransportKind::Direct
            },
            last_seen_unix: u64::try_from(self.last_seen_epoch.max(0)).unwrap_or_default(),
        };
        // Keep the durable mesh ULA when it is the current derivation.
        let derived = record.ula;
        let stored: Option<std::net::Ipv6Addr> =
            libredev_mesh::ula::MeshAddr::from_str(&self.mesh_addr)
                .ok()
                .map(libredev_mesh::ula::MeshAddr::ipv6);
        Some(PeerRecord {
            ula: stored
                .filter(|addr| !libredev_mesh::ula::is_legacy_mesh_addr(*addr, self.node_id))
                .unwrap_or(derived),
            ..record
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn channel_name_is_stable() {
        assert_eq!(PEERS_CHANNEL, "libredev_mesh_peer_state");
    }

    #[test]
    fn row_round_trips_a_record() {
        let record = PeerRecord {
            node_id: Uuid::now_v7(),
            public_key: PublicKey([9u8; 32]),
            ula: libredev_mesh::ula::ula_from_uuid(Uuid::nil()),
            endpoints: vec!["203.0.113.5:41702".parse().expect("addr")],
            transport: TransportKind::Relay,
            last_seen_unix: 1_700_000_000,
        };
        let node = record.to_node();
        let row = PeerRow {
            node_id: record.node_id,
            public_key: record.public_key.as_bytes().to_vec(),
            mesh_addr: node.mesh_addr,
            endpoints: node.endpoints,
            transport: "relay".to_owned(),
            last_seen_epoch: 1_700_000_000,
        };
        let back = row.into_record().expect("decodes");
        assert_eq!(back.node_id, record.node_id);
        assert_eq!(back.public_key.as_bytes(), record.public_key.as_bytes());
        assert_eq!(back.endpoints, record.endpoints);
        assert_eq!(back.transport, TransportKind::Relay);
        assert_eq!(back.last_seen_unix, 1_700_000_000);
    }
}
