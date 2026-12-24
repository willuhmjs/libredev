//! Postgres-backed node membership and shard rehome (spec 21 section 2.6).
//!
//! Postgres is the only source of truth; a replica holds no authoritative
//! membership state. Each replica:
//!
//! 1. **registers** at boot: one `nodes` row (`is_replica = true`, 0014)
//!    named by its replica id;
//! 2. **heartbeats** every [`DEFAULT_HEARTBEAT`] (spec 21: "row updated
//!    every 5 s"), stamping `heartbeat_at` with a per-row dead-after
//!    threshold of [`DEFAULT_DEAD_AFTER`] (spec 21: "stale > 15 s = dead")
//!    carried in the 0002 `heartbeat_interval` column;
//! 3. **reaps** stale rows on the same tick behind the
//!    `LockSection::MembershipReap` transaction-scoped election: only one
//!    replica flips dead rows to `stopped_at`/`unhealthy` per interval, and
//!    the same transaction stamps `disconnected_at` on agent rows still
//!    marked connected through a reaped replica, plus rows whose
//!    `last_connected_at` has aged past the `agent.disconnect_grace` window
//!    without an explicit close, so no ghost "connected" rows survive a
//!    crash or a silent connection loss (spec 21 section 3
//!    `reconnect_churn`).
//!
//! **Shard rehome is recomputed, not negotiated.** Ownership of an owner's
//! shard is `fnv1a(owner_id) % live_replicas` over the sorted live replica
//! id set ([`NodeMembership::shard_owner`]); every replica derives the same
//! answer from the same membership view, so when a replica stops
//! heartbeating its shards move deterministically once the reap lands.
//! Timings: crash at T, dead at T + 15 s (heartbeat threshold), membership
//! view updated by the next reap tick within [`DEFAULT_HEARTBEAT`], so
//! placement changes are visible by T + 20 s (spec 21 section 3
//! `replica_failure`: "shard rehomes < 20 s"). Agents reconnect to their
//! recomputed owner with client backoff; the advisory-lock shard guard
//! (`LockSection::MeshShard`) keeps a split-brain replica from
//! double-driving a shard during the window.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration as StdDuration;

use sqlx::PgPool;
use uuid::Uuid;

use libredev_db::coord::{self, LockSection};

use super::coordination::{CoordinationTelemetry, NoopCoordinationTelemetry, SingletonOutcome};

/// Heartbeat cadence (spec 21 section 2.6: "row updated every 5 s").
pub const DEFAULT_HEARTBEAT: StdDuration = StdDuration::from_secs(5);

/// Dead threshold (spec 21 section 2.6: "stale > 15 s = dead"); stored
/// per-row in `nodes.heartbeat_interval` so the 0002 liveness rule is the
/// staleness test.
pub const DEFAULT_DEAD_AFTER: StdDuration = StdDuration::from_secs(15);

/// Default agent disconnect grace, matching `AgentConfig::default()`:
/// an agent row still marked connected whose `last_connected_at` has aged
/// past this window had no heartbeat AND no explicit close, so the reap
/// stamps it disconnected (ghost close). The negotiated heartbeat cadence
/// (20 s) is comfortably inside this window, so a live agent can never be
/// swept. Boot passes the deployment's `agent.disconnect_grace` through
/// [`NodeMembership::with_disconnect_grace`].
pub const DEFAULT_DISCONNECT_GRACE: StdDuration = StdDuration::from_secs(60);

/// Replica registry rows are deployment-wide, not org-owned; the NOT NULL
/// `organization_id` carries the nil-UUID sentinel (documented in 0014).
const REPLICA_ORGANIZATION_SENTINEL: Uuid = Uuid::nil();

/// Registers, heartbeats, and reaps control-plane replicas. Cheap to clone
/// through [`Arc`]; [`NodeMembership::spawn_loop`] owns one task per
/// replica.
pub struct NodeMembership {
    pool: PgPool,
    replica_id: Uuid,
    hostname: String,
    version: String,
    relay_address: String,
    heartbeat: StdDuration,
    dead_after: StdDuration,
    disconnect_grace: StdDuration,
    telemetry: Arc<dyn CoordinationTelemetry>,
}

/// One reap tick's tallies.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReapReport {
    /// This replica lost the reap election and did nothing.
    pub skipped: bool,
    /// Replica ids this tick marked stale (crash or missed heartbeats).
    pub reaped: Vec<Uuid>,
    /// Agent rows whose ghost "connected" state the reap closed: rows tied
    /// to a reaped replica plus rows whose `last_connected_at` aged past
    /// the `agent.disconnect_grace` window without an explicit close.
    pub ghosts_disconnected: u64,
}

/// Maps storage failures into the crate error with a context string.
fn db_err(context: &'static str, error: sqlx::Error) -> libredev_common::Error {
    libredev_common::Error::from_source(context, Box::new(error))
}

impl NodeMembership {
    #[must_use]
    pub fn new(
        pool: PgPool,
        replica_id: Uuid,
        hostname: impl Into<String>,
        version: impl Into<String>,
    ) -> Self {
        Self {
            pool,
            replica_id,
            hostname: hostname.into(),
            version: version.into(),
            relay_address: String::new(),
            heartbeat: DEFAULT_HEARTBEAT,
            dead_after: DEFAULT_DEAD_AFTER,
            disconnect_grace: DEFAULT_DISCONNECT_GRACE,
            telemetry: Arc::new(NoopCoordinationTelemetry),
        }
    }

    /// This replica's advertised relay endpoint (`nodes.relay_address`).
    #[must_use]
    pub fn with_relay_address(mut self, relay_address: impl Into<String>) -> Self {
        self.relay_address = relay_address.into();
        self
    }

    /// Knob override for tests and embedded deployments; production takes
    /// the spec timings.
    #[must_use]
    pub fn with_heartbeat(mut self, heartbeat: StdDuration) -> Self {
        self.heartbeat = heartbeat;
        self
    }

    #[must_use]
    pub fn with_dead_after(mut self, dead_after: StdDuration) -> Self {
        self.dead_after = dead_after;
        self
    }

    /// Stamp the deployment's `agent.disconnect_grace` as the ghost-close
    /// window: every reap tick also closes agent rows still marked
    /// connected whose `last_connected_at` aged past this window (silent
    /// connection loss on a replica that is itself alive). Explicit closes
    /// and never-connected rows are untouched by the sweep.
    #[must_use]
    pub fn with_disconnect_grace(mut self, disconnect_grace: StdDuration) -> Self {
        self.disconnect_grace = disconnect_grace;
        self
    }

    #[must_use]
    pub fn with_telemetry(mut self, telemetry: Arc<dyn CoordinationTelemetry>) -> Self {
        self.telemetry = telemetry;
        self
    }

    #[must_use]
    pub fn replica_id(&self) -> Uuid {
        self.replica_id
    }

    /// Insert-or-revive this replica's registry row (boot path, and the
    /// self-heal when a heartbeat finds the row gone).
    ///
    /// # Errors
    ///
    /// Propagates storage failures.
    pub async fn register(&self) -> Result<(), libredev_common::Error> {
        sqlx::query(
            "INSERT INTO nodes
                 (id, organization_id, name, region, network_endpoint, version,
                  is_foreign, status, heartbeat_at, heartbeat_interval,
                  hostname, is_primary, relay_address, started_at, is_replica)
             VALUES ($1, $2, $3, '', '', $4, false, 'ready', now(),
                     $5::interval, $6, true, $7, now(), true)
             ON CONFLICT (id) DO UPDATE
                SET hostname = EXCLUDED.hostname,
                    version = EXCLUDED.version,
                    relay_address = EXCLUDED.relay_address,
                    heartbeat_interval = EXCLUDED.heartbeat_interval,
                    is_replica = true,
                    status = 'ready',
                    heartbeat_at = now(),
                    stopped_at = NULL,
                    updated_at = now()",
        )
        .bind(self.replica_id)
        .bind(REPLICA_ORGANIZATION_SENTINEL)
        .bind(self.replica_id.to_string())
        .bind(&self.version)
        .bind(
            chrono::TimeDelta::from_std(self.dead_after)
                .unwrap_or_else(|_| chrono::TimeDelta::seconds(15)),
        )
        .bind(&self.hostname)
        .bind(&self.relay_address)
        .execute(&self.pool)
        .await
        .map_err(|error| db_err("register replica node", error))?;
        Ok(())
    }

    /// Stamp this replica's heartbeat. A row the reap already closed (long
    /// pause on a live replica) is revived here; a crashed replica never
    /// reaches this path, which is what makes staleness the death signal.
    ///
    /// # Errors
    ///
    /// Propagates storage failures.
    pub async fn heartbeat(&self) -> Result<(), libredev_common::Error> {
        let stamped = sqlx::query(
            "UPDATE nodes
                SET heartbeat_at = now(), status = 'ready', stopped_at = NULL,
                    updated_at = now()
              WHERE id = $1",
        )
        .bind(self.replica_id)
        .execute(&self.pool)
        .await
        .map_err(|error| db_err("replica heartbeat", error))?
        .rows_affected();
        if stamped == 0 {
            return self.register().await;
        }
        Ok(())
    }

    /// The live replica set: rows registered as replicas, not stopped or
    /// soft-deleted, whose heartbeat is inside their dead-after threshold.
    /// Sorted by id so every replica derives identical shard placement from
    /// the same view.
    ///
    /// # Errors
    ///
    /// Propagates storage failures.
    pub async fn live_replica_ids(&self) -> Result<Vec<Uuid>, libredev_common::Error> {
        sqlx::query_scalar::<_, Uuid>(
            "SELECT id FROM nodes
              WHERE is_replica AND deleted_at IS NULL AND stopped_at IS NULL
                AND heartbeat_at + heartbeat_interval >= now()
              ORDER BY id",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(|error| db_err("read live replicas", error))
    }

    /// One reap tick under the `MembershipReap` election: stale replica
    /// rows are closed, then agent rows still marked connected through a
    /// reaped replica are stamped disconnected, all in one transaction.
    /// `Ok(reported)` with `skipped = true` is the clean loss.
    ///
    /// A replica never reaps its own row: self-liveness is the heartbeat's
    /// job, and flapping one's own registry row mid-tick would churn the
    /// membership view the reaper is publishing.
    ///
    /// # Errors
    ///
    /// Propagates storage failures after rollback.
    pub async fn reap_once(&self) -> Result<ReapReport, libredev_common::Error> {
        let section_name = LockSection::MembershipReap.name();
        let Some(guard) = coord::acquire(&self.pool, LockSection::MembershipReap)
            .await
            .map_err(|error| db_err("begin membership reap", error))?
        else {
            self.telemetry
                .record_singleton(&section_name, SingletonOutcome::Skipped);
            return Ok(ReapReport {
                skipped: true,
                ..ReapReport::default()
            });
        };
        match self.reap_guarded(guard).await {
            Ok(report) => {
                self.telemetry
                    .record_singleton(&section_name, SingletonOutcome::Ran);
                Ok(report)
            }
            Err(error) => {
                self.telemetry
                    .record_singleton(&section_name, SingletonOutcome::Error);
                Err(error)
            }
        }
    }

    /// The guarded reap body: dead rows closed and ghost agents stamped in
    /// the same transaction as the election lock.
    async fn reap_guarded(
        &self,
        mut guard: coord::Guard<'_>,
    ) -> Result<ReapReport, libredev_common::Error> {
        let reaped: Vec<Uuid> = sqlx::query_scalar(
            "UPDATE nodes
                SET stopped_at = now(), status = 'unhealthy', updated_at = now()
              WHERE is_replica AND deleted_at IS NULL AND stopped_at IS NULL
                AND id <> $1
                AND heartbeat_at + heartbeat_interval < now()
              RETURNING id",
        )
        .bind(self.replica_id)
        .fetch_all(&mut **guard.tx())
        .await
        .map_err(|error| db_err("reap stale replicas", error))?;
        let mut ghosts_disconnected = 0;
        if !reaped.is_empty() {
            ghosts_disconnected = sqlx::query(
                "UPDATE workspace_agents
                    SET disconnected_at = now(), updated_at = now()
                  WHERE deleted_at IS NULL
                    AND disconnected_at IS NULL
                    AND last_connected_replica_id = ANY($1)",
            )
            .bind(&reaped)
            .execute(&mut **guard.tx())
            .await
            .map_err(|error| db_err("disconnect ghost agents", error))?
            .rows_affected();
        }
        // `agent.disconnect_grace` ghost sweep (runs on every tick, behind
        // the same single-reaper election): a row still marked connected
        // with no heartbeat inside the grace window had no explicit close
        // — the connection died silently (proxy drop, crashed process
        // without close, replica that healed its own row). Never-connected
        // rows are excluded: they ride their `connection_timeout_s` lease
        // into the `timeout` status, and explicitly closed rows already
        // carry `disconnected_at`. The heartbeat cadence (20 s default)
        // stays inside the window, so a connected agent can never be
        // swept; the status projection applies the same window
        // (`builds::store::AGENT_STATUS_SQL`), so this write only persists
        // what the read already answers.
        let grace_closed = sqlx::query(
            "UPDATE workspace_agents
                SET disconnected_at = now(), updated_at = now()
              WHERE deleted_at IS NULL
                AND disconnected_at IS NULL
                AND first_connected_at IS NOT NULL
                AND COALESCE(last_connected_at, first_connected_at)
                    < now() - $1::interval",
        )
        .bind(
            chrono::TimeDelta::from_std(self.disconnect_grace)
                .unwrap_or_else(|_| chrono::TimeDelta::seconds(60)),
        )
        .execute(&mut **guard.tx())
        .await
        .map_err(|error| db_err("close grace-expired agent ghosts", error))?
        .rows_affected();
        ghosts_disconnected += grace_closed;
        guard
            .commit()
            .await
            .map_err(|error| db_err("commit membership reap", error))?;
        self.telemetry
            .note_stale_replicas(u64::try_from(reaped.len()).unwrap_or(u64::MAX));
        self.telemetry.note_ghosts_disconnected(ghosts_disconnected);
        if !reaped.is_empty() {
            tracing::info!(
                reaped = %reaped.iter().map(ToString::to_string).collect::<Vec<_>>().join(", "),
                ghosts_disconnected,
                "membership reap closed stale replica rows"
            );
        }
        Ok(ReapReport {
            skipped: false,
            reaped,
            ghosts_disconnected,
        })
    }

    /// Deterministic shard placement: the live replica owning `owner_id`'s
    /// shard. `live` must be the sorted [`Self::live_replica_ids`] view; an
    /// empty view owns nothing (clients ride reconnect backoff until a
    /// replica is live again).
    #[must_use]
    pub fn shard_owner(owner_id: Uuid, live: &[Uuid]) -> Option<Uuid> {
        if live.is_empty() {
            return None;
        }
        let hash = fnv1a64(owner_id.as_bytes());
        let slot = usize::try_from(hash % live.len() as u64).unwrap_or(0); // hash < len <= usize::MAX
        live.get(slot).copied()
    }

    /// Members of `previous` no longer in `current` (sorted views). A
    /// non-empty result is a membership change: every shard slot moves at
    /// most to a different live replica, so the count of departed replicas
    /// is what the rehome counter tracks.
    #[must_use]
    pub fn departed(previous: &[Uuid], current: &[Uuid]) -> Vec<Uuid> {
        let current: BTreeSet<Uuid> = current.iter().copied().collect();
        previous
            .iter()
            .copied()
            .filter(|id| !current.contains(id))
            .collect()
    }

    /// The per-replica membership task: register once, then per heartbeat
    /// interval: heartbeat, reap, refresh the live view, and count rehomes
    /// for departed replicas. Runs until aborted by the caller (drain
    /// stops it alongside the other sweepers).
    #[must_use]
    pub fn spawn_loop(self: Arc<Self>) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            if let Err(error) = self.register().await {
                tracing::error!(%error, replica = %self.replica_id, "node registration failed");
            }
            let mut previous = self.live_replica_ids().await.unwrap_or_default();
            loop {
                tokio::time::sleep(self.heartbeat).await;
                if let Err(error) = self.heartbeat().await {
                    tracing::warn!(%error, "replica heartbeat failed");
                    continue;
                }
                if let Err(error) = self.reap_once().await {
                    tracing::warn!(%error, "membership reap failed");
                }
                let Ok(live) = self.live_replica_ids().await else {
                    continue;
                };
                self.telemetry
                    .note_live_replicas(i64::try_from(live.len()).unwrap_or(i64::MAX));
                let gone = Self::departed(&previous, &live);
                if !gone.is_empty() {
                    // Every owner hashing to a departed slot rehomes on the
                    // recomputed placement; one counted event per departed
                    // replica (see module docs).
                    self.telemetry
                        .note_rehomes(u64::try_from(gone.len()).unwrap_or(u64::MAX));
                    tracing::info!(
                        departed = %gone.iter().map(ToString::to_string).collect::<Vec<_>>().join(", "),
                        live = live.len(),
                        "mesh shard membership changed; shard ownership recomputed"
                    );
                }
                previous = live;
            }
        })
    }
}

/// FNV-1a 64-bit over the owner id bytes. Local copy of the derivation used
/// by the lock registry; shard placement is internal to this module's
/// contract and must stay stable across replicas and builds.
const fn fnv1a64(input: &[u8]) -> u64 {
    const OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
    const PRIME: u64 = 0x0000_0100_0000_01b3;
    let mut hash = OFFSET_BASIS;
    let mut i = 0;
    while i < input.len() {
        hash ^= input[i] as u64;
        hash = hash.wrapping_mul(PRIME);
        i += 1;
    }
    hash
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shard_owner_is_deterministic_and_stable() {
        let a = Uuid::from_u128(1);
        let b = Uuid::from_u128(2);
        let live = [a, b];
        let owner = Uuid::from_u128(42);
        assert_eq!(
            NodeMembership::shard_owner(owner, &live),
            NodeMembership::shard_owner(owner, &live)
        );
        assert_eq!(NodeMembership::shard_owner(owner, &[]), None);
        assert_eq!(NodeMembership::shard_owner(owner, &[a]), Some(a));
    }

    #[test]
    fn departing_replica_moves_some_shard_owners() {
        let a = Uuid::from_u128(1);
        let b = Uuid::from_u128(2);
        // Across enough owners, a two-replica view and a one-replica view
        // must disagree: the departed replica's slots rehome.
        let moved = (0..256u128)
            .map(Uuid::from_u128)
            .filter(|owner| {
                NodeMembership::shard_owner(*owner, &[a, b])
                    != Some(NodeMembership::shard_owner(*owner, &[a]).unwrap_or(a))
            })
            .count();
        assert!(
            moved > 0,
            "owners hashed to the departed replica must rehome"
        );
    }

    #[test]
    fn departed_reports_set_difference_in_order() {
        let (a, b, c) = (Uuid::from_u128(1), Uuid::from_u128(2), Uuid::from_u128(3));
        assert_eq!(NodeMembership::departed(&[a, b, c], &[a, c]), vec![b]);
        assert_eq!(
            NodeMembership::departed(&[a, b], &[a, b, c]),
            [] as [uuid::Uuid; 0]
        );
        assert_eq!(NodeMembership::departed(&[a], &[]), vec![a]);
    }

    #[test]
    fn default_disconnect_grace_matches_the_advertised_config_default() {
        // The ghost sweep must not disagree with the projection default:
        // `agent.disconnect_grace` (libredev-config) is the single knob.
        assert_eq!(
            DEFAULT_DISCONNECT_GRACE,
            libredev_config::AgentConfig::default().disconnect_grace
        );
        // And the negotiated heartbeat cadence stays inside the window so
        // a connected agent can never be swept (20 s < grace).
        let heartbeat = StdDuration::from_millis(20_000);
        assert!(heartbeat * 2 < DEFAULT_DISCONNECT_GRACE);
    }

    #[test]
    fn disconnect_grace_builder_overrides_the_default() {
        let pool_builder_grace = StdDuration::from_secs(7);
        let membership = NodeMembership::new(
            sqlx::PgPool::connect_lazy("postgres://localhost/unused").expect("lazy pool"),
            Uuid::from_u128(1),
            "host",
            "v",
        )
        .with_disconnect_grace(pool_builder_grace);
        assert_eq!(membership.disconnect_grace, pool_builder_grace);
        let untouched = NodeMembership::new(
            sqlx::PgPool::connect_lazy("postgres://localhost/unused").expect("lazy pool"),
            Uuid::from_u128(2),
            "host",
            "v",
        );
        assert_eq!(untouched.disconnect_grace, DEFAULT_DISCONNECT_GRACE);
    }
}
