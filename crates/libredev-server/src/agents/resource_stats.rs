//! Agent resource-sample persistence and read projection (0056).
//!
//! Ingest: `POST /agent/stats` calls [`record_sample`] alongside the
//! `agent_stats` counters write, so every report's CPU/memory measurement
//! lands in `agent_resource_samples` with the same tenant identity tuple
//! the counters row carries (owner `user_id`, `agent_id`, `workspace_id`,
//! `template_id`) and a server-clock `collected_at`. Samples the agent
//! could not measure honestly (non-finite CPU) are refused with a warning
//! instead of being clamped into existence.
//!
//! Reads: [`fetch_agent_resource_stats`] answers the "current + bounded
//! recent history" projection embedded in the authorized agent-detail read
//! (`GET /agents/{agent_id}` in `detail.rs`, which owns the workspace-read
//! gate and the existence-hiding 404). Every statement is agent-scoped by
//! `agent_id`; cross-tenant reads are not expressible through this module,
//! and the row's own identity columns let storage-level tests prove a
//! sample can never be attributed to another agent's tenant.
//!
//! Retention is EXPLICIT and table-owned. [`RESOURCE_SAMPLE_RETENTION_SECS`]
//! (24 h) is enforced in the ingest path: each accepted sample sweeps this
//! agent's expired rows. That is a deliberate, documented policy for THIS
//! table only — the open partition/retention question on `agent_stats`
//! (OQ2, 0004) is neither inherited nor resolved here, and nothing in this
//! module reads or prunes `agent_stats`.

use sqlx::PgPool;
use uuid::Uuid;

use libredev_types::agents::{
    AgentResourceSample, AgentResourceStats, AgentResourceUsage,
};

/// Declared retention horizon: samples older than this are pruned from the
/// ingest path and never surface through reads. Projected to readers as
/// `AgentResourceStats::retention_secs` so the UI states the horizon
/// instead of assuming one.
pub(crate) const RESOURCE_SAMPLE_RETENTION_SECS: i64 = 24 * 60 * 60;
/// Recent-history view window: how far back the bounded history reaches.
/// Must stay inside the retention horizon; the cap below bounds the payload.
pub(crate) const RECENT_SAMPLE_WINDOW_SECS: i64 = 60 * 60;
/// Hard cap on the recent-history view (newest-first): one hour of
/// default-cadence (60 s) samples with headroom for negotiated intervals.
pub(crate) const RECENT_SAMPLE_CAP: i64 = 240;

/// Tenant identity the ingest path stamps on one sample, taken from the
/// token-scoped agent context — never from report content.
pub(crate) struct ResourceSampleIdentity {
    pub(crate) user_id: Uuid,
    pub(crate) agent_id: Uuid,
    pub(crate) workspace_id: Uuid,
    pub(crate) template_id: Uuid,
}

/// Filter/clamp one agent-reported CPU value at the storage boundary.
/// Non-finite values (NaN, ±inf from a broken sampler) are refused — the
/// caller warns and skips, because a fabricated zero would lie. Negative
/// readings (clock/ticks artifacts) clamp to the honest floor of `0.0`.
fn sanitize_cpu_percent(value: f64) -> Option<f64> {
    if !value.is_finite() {
        return None;
    }
    Some(value.max(0.0))
}

/// Widen the agent's `u64` byte count to the column's `bigint` without
/// overflow theater: values beyond `i64::MAX` saturate rather than fail
/// the whole stats report over a physically absurd reading.
fn sanitize_memory_bytes(value: u64) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX)
}

/// Bind helper for the `now() - $n::double precision * interval '1 second'`
/// window predicates. The declared constants sit far below `2^53`, so the
/// conversion is exact; the saturating fallback keeps a future constant
/// that outgrows f64 from silently shrinking its window.
fn interval_seconds(secs: i64) -> f64 {
    f64::try_from(secs).unwrap_or(f64::MAX)
}

/// Persist one report's resource sample and sweep the agent's expired
/// samples. Returns `Ok(())` without writing when the CPU reading is
/// unmeasurable — one bad sampler tick must not fail the stats report the
/// counters (and usage accounting) already landed with.
pub(crate) async fn record_sample(
    pool: &PgPool,
    identity: &ResourceSampleIdentity,
    cpu_percent: f64,
    memory_bytes: u64,
) -> Result<(), sqlx::Error> {
    let Some(cpu_percent) = sanitize_cpu_percent(cpu_percent) else {
        tracing::warn!(
            agent_id = %identity.agent_id,
            cpu_percent,
            "refusing unmeasurable cpu sample; counters were still recorded"
        );
        return Ok(());
    };
    sqlx::query(
        "INSERT INTO agent_resource_samples
                (user_id, agent_id, workspace_id, template_id,
                 cpu_percent, memory_bytes)
         VALUES ($1, $2, $3, $4, $5, $6)",
    )
    .bind(identity.user_id)
    .bind(identity.agent_id)
    .bind(identity.workspace_id)
    .bind(identity.template_id)
    .bind(cpu_percent)
    .bind(sanitize_memory_bytes(memory_bytes))
    .execute(pool)
    .await?;
    // Ingest-path retention: bounded by the (agent_id, collected_at DESC)
    // index, so the steady-state sweep deletes zero rows. Boundary semantics
    // are inclusive — a sample exactly `retention` old survives
    // (strictly-older rows are the ones pruned), matching the read
    // predicate below.
    sqlx::query(
        "DELETE FROM agent_resource_samples
          WHERE agent_id = $1
            AND collected_at < now() - ($2::double precision * interval '1 second')",
    )
    .bind(identity.agent_id)
    .bind(interval_seconds(RESOURCE_SAMPLE_RETENTION_SECS))
    .execute(pool)
    .await?;
    Ok(())
}

#[derive(sqlx::FromRow)]
struct CurrentRow {
    cpu_percent: f64,
    memory_bytes: i64,
    collected_at: chrono::DateTime<chrono::Utc>,
    age_seconds: i64,
}

#[derive(sqlx::FromRow)]
struct RecentRow {
    collected_at: chrono::DateTime<chrono::Utc>,
    cpu_percent: f64,
    memory_bytes: i64,
}

/// Project one agent's current usage and bounded recent history. `current`
/// is `None` when no sample exists inside the retention window: an honest
/// "no data yet / all pruned", never a zeroed-out success. `recent` is
/// newest-first and view-bounded (window + cap), independent of how much
/// retention still holds.
pub(crate) async fn fetch_agent_resource_stats(
    pool: &PgPool,
    agent_id: Uuid,
) -> Result<AgentResourceStats, sqlx::Error> {
    let current = sqlx::query_as::<_, CurrentRow>(
        "SELECT cpu_percent, memory_bytes, collected_at,
                EXTRACT(EPOCH FROM (now() - collected_at))::bigint AS age_seconds
           FROM agent_resource_samples
          WHERE agent_id = $1
            AND collected_at >= now() - ($2::double precision * interval '1 second')
          ORDER BY collected_at DESC
          LIMIT 1",
    )
    .bind(agent_id)
    .bind(interval_seconds(RESOURCE_SAMPLE_RETENTION_SECS))
    .fetch_optional(pool)
    .await?
    .map(|row| AgentResourceUsage {
        cpu_percent: row.cpu_percent,
        memory_bytes: row.memory_bytes,
        collected_at: row.collected_at,
        age_seconds: row.age_seconds,
    });

    let recent = sqlx::query_as::<_, RecentRow>(
        "SELECT collected_at, cpu_percent, memory_bytes
           FROM agent_resource_samples
          WHERE agent_id = $1
            AND collected_at >= now() - ($2::double precision * interval '1 second')
          ORDER BY collected_at DESC
          LIMIT $3",
    )
    .bind(agent_id)
    .bind(interval_seconds(RECENT_SAMPLE_WINDOW_SECS))
    .bind(RECENT_SAMPLE_CAP)
    .fetch_all(pool)
    .await?
    .into_iter()
    .map(|row| AgentResourceSample {
        collected_at: row.collected_at,
        cpu_percent: row.cpu_percent,
        memory_bytes: row.memory_bytes,
    })
    .collect();

    Ok(AgentResourceStats {
        current,
        recent,
        retention_secs: RESOURCE_SAMPLE_RETENTION_SECS,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cpu_sanitizer_refuses_unmeasurable_and_clamps_negative() {
        assert_eq!(sanitize_cpu_percent(f64::NAN), None);
        assert_eq!(sanitize_cpu_percent(f64::INFINITY), None);
        assert_eq!(sanitize_cpu_percent(f64::NEG_INFINITY), None);
        assert_eq!(sanitize_cpu_percent(-3.5), Some(0.0));
        assert_eq!(sanitize_cpu_percent(0.0), Some(0.0));
        assert_eq!(sanitize_cpu_percent(42.5), Some(42.5));
    }

    #[test]
    fn memory_widening_saturates_instead_of_failing() {
        assert_eq!(sanitize_memory_bytes(0), 0);
        assert_eq!(sanitize_memory_bytes(1_073_741_824), 1_073_741_824);
        assert_eq!(sanitize_memory_bytes(u64::MAX), i64::MAX);
    }

    #[test]
    fn declared_policy_is_coherent() {
        // The recent window is a view bound INSIDE the retention horizon,
        // and the cap bounds the payload independently of cadence.
        assert!(RECENT_SAMPLE_WINDOW_SECS <= RESOURCE_SAMPLE_RETENTION_SECS);
        assert!(RESOURCE_SAMPLE_RETENTION_SECS > 0);
        assert!(RECENT_SAMPLE_CAP > 0);
    }
}
