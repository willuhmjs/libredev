//! `GET /replicas`: control-plane replica health for the UI (spec 21
//! section 2.6 "Replica liveness for UI"; the `/api/v1/replicas` path is
//! the M5 fork resolution in spec 26, admin-scoped per spec 02).
//!
//! Data source is the membership layer's registry: the same `nodes` rows
//! [`super::membership::NodeMembership`] registers, heartbeats, and reaps.
//! `healthy` is computed in SQL with the identical staleness predicate the
//! membership view uses (not stopped, heartbeat inside the per-row
//! dead-after window), so this endpoint and the shard-placement view read
//! the same liveness answer at the same instant.
//!
//! Authorization gates on the site-scoped `"deployment"` pseudo-resource
//! (the site wildcard grant passes, everyone else gets the canonical 403),
//! the same funnel the token-rotation admin surface uses.
//!
//! # Honest omissions
//!
//! Coder's replica view carries per-replica database and replica
//! sub-reports (stable-code `friendly`/`hint` messages) and a build-info
//! block with external/native URLs. None of that is computable from the
//! corpus-mandated data source: a replica's database health is never
//! recorded per-row (`nodes.database_latency_ms` stays at its 0 default
//! because the boot path never writes it, so surfacing it would be a
//! fabricated number), and `nodes.network_endpoint` is registered empty
//! for replica rows. `relay_address` is the one address the membership
//! layer actually advertises, so it is the only URL surfaced, and only
//! when set. When a future heartbeat path records per-replica database
//! health, extend [`libredev_types::ReplicaView`] rather than deriving a
//! guess here.

use axum::{Json, Router, extract::State, routing::get};
use chrono::{DateTime, Utc};
use libredev_types::{ReplicaStatus, ReplicaView, ReplicasResponse};
use sqlx::{PgPool, Row as _};

use crate::{
    ApiError, AppState,
    authorization::{
        guard::Authorizer,
        model::{Action, Resource},
    },
};

/// Authorization funnel target. Deployment infrastructure, not an
/// org-owned row; deliberately a local constant for the same reason the
/// token-rotation surface documents its own: deployment-scoped
/// pseudo-resources must not silently start sharing a permission entry.
const DEPLOYMENT_RESOURCE: &str = "deployment";

/// Build the replica health routes (paths relative to `/api/v1`). Merged
/// by `router.rs::api_router_with_auth`
/// (`.merge(crate::scheduler::replicas::routes())`).
pub fn routes() -> Router<AppState> {
    Router::new().route("/replicas", get(list_replicas))
}

async fn list_replicas(
    State(state): State<AppState>,
    authorizer: Authorizer,
) -> Result<Json<ReplicasResponse>, ApiError> {
    authorizer.require(Action::Read, &Resource::new(DEPLOYMENT_RESOURCE))?;
    let pool = state.db.ok_or_else(|| {
        ApiError::from(libredev_common::Error::unavailable(
            "Replica health reads the durable registry; start with LIBREDEV_DATABASE_URL.",
        ))
    })?;
    let replicas = read_replicas(&pool).await?;
    let count = u32::try_from(replicas.len()).unwrap_or(u32::MAX);
    Ok(Json(ReplicasResponse { count, replicas }))
}

/// One read of the replica registry, ascending by id (the membership sort
/// order). Reaped rows are included: the UI story is "which replicas
/// existed and what is their state", with `healthy`/`stopped_at` carrying
/// the liveness answer.
async fn read_replicas(pool: &PgPool) -> Result<Vec<ReplicaView>, ApiError> {
    let rows = sqlx::query(
        "SELECT id, name, hostname, version, status,
                (stopped_at IS NULL
                    AND heartbeat_at + heartbeat_interval >= now()) AS healthy,
                is_primary,
                NULLIF(relay_address, '') AS relay_address,
                started_at,
                stopped_at,
                heartbeat_at,
                EXTRACT(EPOCH FROM heartbeat_interval)::bigint AS dead_after_seconds
           FROM nodes
          WHERE is_replica AND deleted_at IS NULL
          ORDER BY id",
    )
    .fetch_all(pool)
    .await
    .map_err(|error| {
        ApiError::from(libredev_common::Error::from_source(
            "read replica registry",
            Box::new(error),
        ))
    })?;
    Ok(rows
        .into_iter()
        .map(|row| ReplicaView {
            id: row.get("id"),
            name: row.get("name"),
            hostname: row.get("hostname"),
            version: row.get("version"),
            status: status_view(&row.get::<String, _>("status")),
            healthy: row.get("healthy"),
            is_primary: row.get("is_primary"),
            relay_address: row.get("relay_address"),
            started_at: row.get::<DateTime<Utc>, _>("started_at"),
            stopped_at: row.get::<Option<DateTime<Utc>>, _>("stopped_at"),
            heartbeat_at: row.get::<DateTime<Utc>, _>("heartbeat_at"),
            dead_after_seconds: row.get("dead_after_seconds"),
        })
        .collect())
}

/// The `nodes.status` CHECK vocabulary mapped to the wire enum; any value
/// outside it decodes to `Unknown` rather than being dropped, so a widened
/// CHECK never fails the whole list.
fn status_view(status: &str) -> ReplicaStatus {
    match status {
        "registered" => ReplicaStatus::Registered,
        "ready" => ReplicaStatus::Ready,
        "unhealthy" => ReplicaStatus::Unhealthy,
        "draining" => ReplicaStatus::Draining,
        "drained" => ReplicaStatus::Drained,
        _ => ReplicaStatus::Unknown,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_view_covers_the_check_vocabulary() {
        assert_eq!(status_view("registered"), ReplicaStatus::Registered);
        assert_eq!(status_view("ready"), ReplicaStatus::Ready);
        assert_eq!(status_view("unhealthy"), ReplicaStatus::Unhealthy);
        assert_eq!(status_view("draining"), ReplicaStatus::Draining);
        assert_eq!(status_view("drained"), ReplicaStatus::Drained);
        assert_eq!(status_view("whatever"), ReplicaStatus::Unknown);
    }
}
