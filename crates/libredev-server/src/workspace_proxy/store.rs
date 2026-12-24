//! Storage, liveness, and relay-map projection for workspace proxies.
//!
//! Liveness is a read-time predicate, not a sweeper column: a proxy is live
//! while it is registered, not deregistered, and its `last_heartbeat_at` is
//! within `heartbeat_ttl_seconds` of now. Region failover therefore needs
//! no write path — a proxy that stops heartbeating leaves the published
//! relay map when its TTL lapses and rejoins only when it registers again.
//!
//! The published map is composed per read from [`RegionSnapshot`], an
//! `Arc`-swapped snapshot refreshed after every registration-plane
//! mutation and periodically by [`spawn_snapshot_sweeper`] (multi-replica
//! correctness: a replica that saw no write still converges inside one
//! sweep interval). The snapshot lives on [`AppState::workspace_proxies`],
//! so test states stay isolated from each other.

use std::sync::{Arc, RwLock};
use std::time::Duration;

use sqlx::{PgPool, Row as _, Transaction};
use uuid::Uuid;

use libredev_mesh::protocol as pb;
use libredev_types::workspace_proxies::{WorkspaceProxy, WorkspaceProxyStatus};

use crate::{ApiError, AppState};

/// Default liveness budget for a proxy that does not pick one.
pub const DEFAULT_TTL_SECONDS: i32 = 120;
/// The token kind segment of proxy credentials (`ldv_px_...`).
pub const PROXY_TOKEN_KIND: &str = "px";
/// Unique-index names whose violations map to a 409.
pub const NAME_INDEX: &str = "workspace_proxies_name_lower_idx";
pub const REGION_INDEX: &str = "workspace_proxies_region_id_idx";
/// The credential lookup index. A rotation may only ever collide with it
/// through a base62 id12 mint collision, which the handler surfaces as an
/// internal error (never a 409: a mint failure is not the operator's input).
pub const TOKEN_INDEX: &str = "workspace_proxies_token_id_idx";
/// Sweep cadence for replicas that observed no registration-plane write.
pub const SWEEP_INTERVAL: Duration = Duration::from_secs(15);
/// Relay WebSocket path advertised for a proxy that registered none.
pub const DEFAULT_WSS_PATH: &str = "/api/v1/relay/ws";

/// Everything the routing surfaces need about one live proxy region. The
/// relay map projects the wire region; `/regions` also uses the display
/// fields (name, icon, wildcard hostname) that the mesh wire type cannot
/// carry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyRegionFacts {
    pub proxy_id: Uuid,
    pub name: String,
    pub display_name: String,
    pub icon: String,
    pub region_id: i32,
    pub wildcard_hostname: String,
    pub endpoint_host: String,
    pub wss_path: String,
    pub stun_port: u16,
}

impl ProxyRegionFacts {
    /// The mesh wire region for this proxy: standalone (`embedded: false`),
    /// WebSocket-only (`tcp_port: 0`, fork decision F7), home-preferring
    /// its own region.
    #[must_use]
    pub fn relay_region(&self) -> pb::RelayRegion {
        let label = if self.display_name.is_empty() {
            self.name.clone()
        } else {
            self.display_name.clone()
        };
        pb::RelayRegion {
            region_id: self.region_id,
            name: label,
            code: self.name.clone(),
            embedded: false,
            nodes: vec![pb::RelayNode {
                name: self.name.clone(),
                host: self.endpoint_host.clone(),
                stun_port: u32::from(self.stun_port),
                tcp_port: 0,
                wss_path: self.wss_path.clone(),
                stun_only: false,
            }],
            home_params: Some(pb::RelayHomeParams {
                preferred_relay: self.region_id,
                relay_latency_ms: std::collections::HashMap::new(),
            }),
        }
    }
}

/// The live-region snapshot shared by one server process (cloned cheaply
/// with `AppState`). Writes swap one `Arc`; reads never block a writer for
/// longer than a pointer store.
#[derive(Debug, Default)]
pub struct RegionSnapshot {
    live: RwLock<Arc<Vec<ProxyRegionFacts>>>,
}

impl RegionSnapshot {
    /// Current live set, ascending by region id.
    #[must_use]
    pub fn load(&self) -> Arc<Vec<ProxyRegionFacts>> {
        self.live
            .read()
            .map(|snapshot| Arc::clone(&snapshot))
            .unwrap_or_else(|poisoned| Arc::clone(&poisoned.into_inner()))
    }

    /// Replace the snapshot wholesale (the refresh path is the only writer).
    pub fn store(&self, facts: Arc<Vec<ProxyRegionFacts>>) {
        let mut slot = self
            .live
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *slot = facts;
    }
}

/// Live proxy regions for `db`: registered, not deregistered, heartbeating
/// inside their TTL, and advertising a relay host. Ordered by region id so
/// composed maps are deterministic.
const LIVE_SQL: &str = "SELECT id, name, display_name, icon, region_id, wildcard_hostname, \
     endpoint_host, wss_path, stun_port \
     FROM workspace_proxies \
     WHERE registered_at IS NOT NULL \
       AND deregistered_at IS NULL \
       AND endpoint_host <> '' \
       AND last_heartbeat_at > now() - make_interval(secs => heartbeat_ttl_seconds) \
     ORDER BY region_id";

/// Read the live set.
///
/// # Errors
///
/// Propagates storage failures; callers keep the previous snapshot.
pub async fn fetch_live_regions(db: &PgPool) -> Result<Vec<ProxyRegionFacts>, sqlx::Error> {
    let rows = sqlx::query(LIVE_SQL).fetch_all(db).await?;
    Ok(rows.iter().map(facts_from_row).collect())
}

fn facts_from_row(row: &sqlx::postgres::PgRow) -> ProxyRegionFacts {
    ProxyRegionFacts {
        proxy_id: row.get("id"),
        name: row.get("name"),
        display_name: row.get("display_name"),
        icon: row.get("icon"),
        region_id: row.get("region_id"),
        wildcard_hostname: row.get("wildcard_hostname"),
        endpoint_host: row.get("endpoint_host"),
        wss_path: row.get("wss_path"),
        stun_port: u16::try_from(row.get::<i32, _>("stun_port")).unwrap_or(0),
    }
}

/// Refresh `snapshot` from `db`, keeping the previous content on failure
/// (a stale map beats an empty one while the database hiccups).
pub async fn refresh_snapshot(db: &PgPool, snapshot: &RegionSnapshot) {
    match fetch_live_regions(db).await {
        Ok(facts) => snapshot.store(Arc::new(facts)),
        Err(error) => {
            tracing::warn!(%error, "workspace proxy region snapshot refresh failed; keeping the previous map")
        }
    }
}

/// Background convergence for replicas that saw no registration-plane
/// write: re-read the live set every [`SWEEP_INTERVAL`] until the pool
/// goes away with the runtime.
pub fn spawn_snapshot_sweeper(
    db: PgPool,
    snapshot: Arc<RegionSnapshot>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(SWEEP_INTERVAL);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            ticker.tick().await;
            refresh_snapshot(&db, &snapshot).await;
        }
    })
}

/// The relay map every consumer serves (`/mesh/relaymap`, the SSE twin,
/// `/regions`): the coordinator/embedded base plus every live proxy region
/// the base does not already carry.
///
/// Dedup is defensive in both directions: a base region keeps its slot on
/// an id collision (the deployment explicitly configured it), and duplicate
/// proxy ids are impossible through the CRUD surface (unique index) but
/// skipped here anyway. Composition order is by region id so the map is
/// stable across reads.
#[must_use]
pub fn compose_relay_map(state: &AppState) -> pb::RelayMap {
    let mut map = state.mesh_service.relay_map(&state.config);
    let live = state.workspace_proxies.load();
    if live.is_empty() {
        return map;
    }
    let mut added: Vec<pb::RelayRegion> = live
        .iter()
        .filter(|region| {
            !map.regions
                .iter()
                .any(|base| base.region_id == region.region_id)
        })
        .map(ProxyRegionFacts::relay_region)
        .collect();
    map.regions.append(&mut added);
    map.regions.sort_by_key(|region| region.region_id);
    map
}

/// The management-row projection of every proxy, newest registration state
/// computed in SQL so list and detail never disagree.
pub(crate) async fn fetch_all(db: &PgPool) -> Result<Vec<WorkspaceProxy>, ApiError> {
    let rows = sqlx::query(SELECT_COLUMNS)
        .fetch_all(db)
        .await
        .map_err(|error| internal("list workspace proxies", &error))?;
    Ok(rows.iter().map(proxy_from_row).collect())
}

/// Fetch one proxy by UUID or case-insensitive name. 404 on a miss or a
/// selector that parses as neither. Both statements are static literals:
/// the only choice is which full query runs, never what it contains.
pub(crate) async fn fetch_by_selector(
    db: &PgPool,
    selector: &str,
) -> Result<WorkspaceProxy, ApiError> {
    let selector = selector.trim();
    let row = match selector.parse::<Uuid>() {
        Ok(id) => {
            sqlx::query(SELECT_COLUMNS_BY_ID)
                .bind(id)
                .fetch_optional(db)
                .await
        }
        Err(_) => {
            sqlx::query(SELECT_COLUMNS_BY_NAME)
                .bind(selector)
                .fetch_optional(db)
                .await
        }
    }
    .map_err(|error| internal("read workspace proxy", &error))?;
    row.as_ref().map(proxy_from_row).ok_or_else(not_found)
}

const SELECT_COLUMNS_BY_ID: &str = concat!(
    "SELECT ",
    "id, name, display_name, icon, region_id, wildcard_hostname, endpoint_host, \
     wss_path, stun_port, heartbeat_ttl_seconds, version, registered_at, \
     last_heartbeat_at, deregistered_at, created_at, \
     CASE WHEN deregistered_at IS NOT NULL THEN 'deregistered' \
          WHEN registered_at IS NULL THEN 'offline' \
          WHEN last_heartbeat_at > now() - make_interval(secs => heartbeat_ttl_seconds) \
          THEN 'connected' ELSE 'unhealthy' END AS status \
     FROM workspace_proxies WHERE id = $1"
);
const SELECT_COLUMNS_BY_NAME: &str = concat!(
    "SELECT ",
    "id, name, display_name, icon, region_id, wildcard_hostname, endpoint_host, \
     wss_path, stun_port, heartbeat_ttl_seconds, version, registered_at, \
     last_heartbeat_at, deregistered_at, created_at, \
     CASE WHEN deregistered_at IS NOT NULL THEN 'deregistered' \
          WHEN registered_at IS NULL THEN 'offline' \
          WHEN last_heartbeat_at > now() - make_interval(secs => heartbeat_ttl_seconds) \
          THEN 'connected' ELSE 'unhealthy' END AS status \
     FROM workspace_proxies WHERE lower(name) = lower($1)"
);

/// Columns of the management projection. `status` is derived, not stored:
/// read-time liveness is the single source of truth.
const SELECT_COLUMNS: &str = concat!(
    "SELECT ",
    "id, name, display_name, icon, region_id, wildcard_hostname, endpoint_host, \
     wss_path, stun_port, heartbeat_ttl_seconds, version, registered_at, \
     last_heartbeat_at, deregistered_at, created_at, \
     CASE WHEN deregistered_at IS NOT NULL THEN 'deregistered' \
          WHEN registered_at IS NULL THEN 'offline' \
          WHEN last_heartbeat_at > now() - make_interval(secs => heartbeat_ttl_seconds) \
          THEN 'connected' ELSE 'unhealthy' END AS status \
     FROM workspace_proxies"
);

fn proxy_from_row(row: &sqlx::postgres::PgRow) -> WorkspaceProxy {
    WorkspaceProxy {
        id: row.get("id"),
        name: row.get("name"),
        display_name: row.get("display_name"),
        icon: row.get("icon"),
        region_id: row.get("region_id"),
        wildcard_hostname: row.get("wildcard_hostname"),
        endpoint_host: row.get("endpoint_host"),
        wss_path: row.get("wss_path"),
        stun_port: u16::try_from(row.get::<i32, _>("stun_port")).unwrap_or(0),
        heartbeat_ttl_seconds: row.get("heartbeat_ttl_seconds"),
        version: row.get("version"),
        status: match row.get::<String, _>("status").as_str() {
            "connected" => WorkspaceProxyStatus::Connected,
            "unhealthy" => WorkspaceProxyStatus::Unhealthy,
            "deregistered" => WorkspaceProxyStatus::Deregistered,
            _ => WorkspaceProxyStatus::Offline,
        },
        registered_at: row.get("registered_at"),
        last_heartbeat_at: row.get("last_heartbeat_at"),
        deregistered_at: row.get("deregistered_at"),
        created_at: row.get("created_at"),
    }
}

/// Insert inputs for the create path.
pub(crate) struct NewProxy<'a> {
    pub name: &'a str,
    pub display_name: &'a str,
    pub icon: &'a str,
    pub wildcard_hostname: &'a str,
    pub region_id: Option<i32>,
    pub heartbeat_ttl_seconds: i32,
    pub token_id: &'a str,
    pub hashed_secret: &'a [u8],
}

/// Insert one proxy row inside `tx`. An unset `region_id` auto-assigns the
/// next free id from 2 upward inside the same statement, so two concurrent
/// creates collide on the unique index (surfaced as 409) rather than both
/// claiming a region.
pub(crate) async fn insert_proxy(
    tx: &mut Transaction<'_, sqlx::Postgres>,
    input: NewProxy<'_>,
) -> Result<WorkspaceProxy, sqlx::Error> {
    let row = sqlx::query(
        "INSERT INTO workspace_proxies \
           (name, display_name, icon, wildcard_hostname, region_id, heartbeat_ttl_seconds, \
            token_id, hashed_secret) \
         VALUES ($1, $2, $3, $4, \
           COALESCE($5, (SELECT COALESCE(MAX(region_id), 1) + 1 FROM workspace_proxies)), \
           $6, $7, $8) \
         RETURNING id, name, display_name, icon, region_id, wildcard_hostname, \
           endpoint_host, wss_path, stun_port, heartbeat_ttl_seconds, version, \
           registered_at, last_heartbeat_at, deregistered_at, created_at, \
           'offline'::text AS status",
    )
    .bind(input.name)
    .bind(input.display_name)
    .bind(input.icon)
    .bind(input.wildcard_hostname)
    .bind(input.region_id)
    .bind(input.heartbeat_ttl_seconds)
    .bind(input.token_id)
    .bind(input.hashed_secret)
    .fetch_one(&mut **tx)
    .await?;
    Ok(proxy_from_row(&row))
}

/// Inputs the management PATCH may change. `None` fields keep their stored
/// values (`COALESCE`); rotation supplies both the new public id segment and
/// its hashed secret together — a half-rotation is not expressible.
pub(crate) struct ProxyUpdate<'a> {
    pub display_name: Option<&'a str>,
    pub icon: Option<&'a str>,
    pub wildcard_hostname: Option<&'a str>,
    pub heartbeat_ttl_seconds: Option<i32>,
    pub region_id: Option<i32>,
    pub token_id: Option<&'a str>,
    pub hashed_secret: Option<&'a [u8]>,
}

/// Lock the row and read the public id segment of its current credential.
/// `FOR UPDATE` serializes concurrent rotations and metadata writes: each
/// rotation replaces a still-live predecessor's bytes or waits, never do
/// both rotations commit blind over each other's trail.
pub(crate) async fn fetch_token_id_for_update(
    tx: &mut Transaction<'_, sqlx::Postgres>,
    id: Uuid,
) -> Result<Option<String>, sqlx::Error> {
    Ok(sqlx::query_scalar::<_, String>(
        "SELECT token_id FROM workspace_proxies WHERE id = $1 FOR UPDATE",
    )
    .bind(id)
    .fetch_optional(&mut **tx)
    .await?)
}

/// Apply the PATCH inside `tx`: unset columns keep their values, `updated_at`
/// moves, and the `RETURNING` projection is the same closed browser-safe row
/// (with `status` derived under the possibly-new TTL/region) every other read
/// answers with. A re-pinned `region_id` that another proxy holds violates
/// the unique index; the caller maps it to a 409, and a mint collision on
/// `token_id` to an internal error. A vanished row answers `None`.
pub(crate) async fn update_proxy(
    tx: &mut Transaction<'_, sqlx::Postgres>,
    id: Uuid,
    update: ProxyUpdate<'_>,
) -> Result<Option<WorkspaceProxy>, sqlx::Error> {
    let row = sqlx::query(concat!(
        "UPDATE workspace_proxies SET ",
        "display_name = COALESCE($2, display_name), ",
        "icon = COALESCE($3, icon), ",
        "wildcard_hostname = COALESCE($4, wildcard_hostname), ",
        "heartbeat_ttl_seconds = COALESCE($5, heartbeat_ttl_seconds), ",
        "region_id = COALESCE($6, region_id), ",
        "token_id = COALESCE($7, token_id), ",
        "hashed_secret = COALESCE($8, hashed_secret), ",
        "updated_at = now() ",
        "WHERE id = $1 RETURNING ",
        "id, name, display_name, icon, region_id, wildcard_hostname, endpoint_host, ",
        "wss_path, stun_port, heartbeat_ttl_seconds, version, registered_at, ",
        "last_heartbeat_at, deregistered_at, created_at, ",
        "CASE WHEN deregistered_at IS NOT NULL THEN 'deregistered' ",
        "WHEN registered_at IS NULL THEN 'offline' ",
        "WHEN last_heartbeat_at > now() - make_interval(secs => heartbeat_ttl_seconds) ",
        "THEN 'connected' ELSE 'unhealthy' END AS status"
    ))
    .bind(id)
    .bind(update.display_name)
    .bind(update.icon)
    .bind(update.wildcard_hostname)
    .bind(update.heartbeat_ttl_seconds)
    .bind(update.region_id)
    .bind(update.token_id)
    .bind(update.hashed_secret)
    .fetch_optional(&mut **tx)
    .await?;
    Ok(row.as_ref().map(proxy_from_row))
}

/// The row behind a presented credential, exactly as the plane must judge
/// it. `token_id` is unique, so one row or none.
pub(crate) struct CredentialRow {
    pub id: Uuid,
    pub name: String,
    pub region_id: i32,
    pub heartbeat_ttl_seconds: i32,
    pub registered_at: Option<chrono::DateTime<chrono::Utc>>,
    pub deregistered_at: Option<chrono::DateTime<chrono::Utc>>,
    pub hashed_secret: Vec<u8>,
}

pub(crate) async fn fetch_credential(
    db: &PgPool,
    token_id: &str,
) -> Result<Option<CredentialRow>, sqlx::Error> {
    let row = sqlx::query(
        "SELECT id, name, region_id, heartbeat_ttl_seconds, registered_at, deregistered_at, \
                hashed_secret \
         FROM workspace_proxies WHERE token_id = $1",
    )
    .bind(token_id)
    .fetch_optional(db)
    .await?;
    Ok(row.map(|row| CredentialRow {
        id: row.get("id"),
        name: row.get("name"),
        region_id: row.get("region_id"),
        heartbeat_ttl_seconds: row.get("heartbeat_ttl_seconds"),
        registered_at: row.get("registered_at"),
        deregistered_at: row.get("deregistered_at"),
        hashed_secret: row.get("hashed_secret"),
    }))
}

/// The canonical `UNAVAILABLE` envelope when the deployment database is not
/// connected (same posture as the provisioner surface).
pub(crate) fn pool(state: &AppState) -> Result<&PgPool, ApiError> {
    state.db.as_ref().ok_or_else(|| {
        ApiError::from(libredev_common::Error::unavailable(
            "The database is not connected.",
        ))
    })
}

pub(crate) fn internal(context: &str, error: &sqlx::Error) -> ApiError {
    tracing::warn!(%error, context, "workspace proxy query failed");
    ApiError::from(
        libredev_common::Error::internal("The request could not be completed.")
            .with_detail(format!("{context}: {error}")),
    )
}

pub(crate) fn validation(field: &str, detail: impl Into<String>) -> ApiError {
    ApiError::from(
        libredev_common::Error::validation("Invalid request.").with_validation(field, detail),
    )
}

pub(crate) fn not_found() -> ApiError {
    ApiError::from(libredev_common::Error::not_found())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn facts(region_id: i32, name: &str) -> ProxyRegionFacts {
        ProxyRegionFacts {
            proxy_id: Uuid::new_v4(),
            name: name.to_owned(),
            display_name: String::new(),
            icon: String::new(),
            region_id,
            wildcard_hostname: String::new(),
            endpoint_host: "relay.example.com".to_owned(),
            wss_path: DEFAULT_WSS_PATH.to_owned(),
            stun_port: 3478,
        }
    }

    #[test]
    fn relay_region_renders_standalone_websocket_only_region() {
        let region = facts(4, "eu-west").relay_region();
        assert_eq!(region.region_id, 4);
        assert_eq!(region.name, "eu-west");
        assert_eq!(region.code, "eu-west");
        assert!(!region.embedded, "a proxy is a standalone relay");
        assert_eq!(region.nodes.len(), 1);
        assert_eq!(region.nodes[0].host, "relay.example.com");
        assert_eq!(region.nodes[0].wss_path, DEFAULT_WSS_PATH);
        assert_eq!(region.nodes[0].tcp_port, 0, "relay v1 is WebSocket-only");
        assert_eq!(region.nodes[0].stun_port, 3478);
        assert_eq!(region.home_params.expect("home params").preferred_relay, 4);
    }

    #[test]
    fn display_name_labels_the_region_but_code_keeps_the_name() {
        let mut proxy = facts(9, "proxy-a");
        proxy.display_name = "Frankfurt".to_owned();
        let region = proxy.relay_region();
        assert_eq!(region.name, "Frankfurt");
        assert_eq!(region.code, "proxy-a");
    }

    #[test]
    fn snapshot_swaps_are_independent_snapshots() {
        let first = RegionSnapshot::default();
        let second = RegionSnapshot::default();
        first.store(Arc::new(vec![facts(2, "a")]));
        assert!(second.load().is_empty(), "states stay isolated");
        assert_eq!(first.load().len(), 1);
        first.store(Arc::new(vec![facts(2, "a"), facts(3, "b")]));
        assert_eq!(first.load().len(), 2);
        first.store(Arc::new(Vec::new()));
        assert!(first.load().is_empty(), "failover removes the region");
    }
}
