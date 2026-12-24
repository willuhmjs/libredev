//! On-demand deployment statistics.
//!
//! Workspace state comes from each live workspace's latest build. Connection
//! and app-session telemetry is aggregated only where the schema has evidence:
//! connection-log events and the latest recent agent stats report per agent.
//! No names, credentials, free-text connection metadata, or synthetic latency
//! values are projected.

use std::collections::{BTreeMap, BTreeSet};

use chrono::{Duration, Utc};
use libredev_types::builds::{Transition, WorkspaceStatus};
use libredev_types::deployment::{
    DeploymentStats, SessionCountApp, SessionCountDeploymentStats, WorkspaceConnectionLatencyMs,
    WorkspaceDeploymentStats,
};
use libredev_types::jobs::JobStatus;
use serde_json::Value;
use sqlx::{PgPool, Row as _};

use crate::{
    ApiError, ApiResult, AppState,
    authn::AuthContext,
    authorization::{Action, Authorizer, Resource},
    workspaces::convert_workspace_status,
};

// `pub(crate)` seam: the metrics collectors (crate::metrics::collectors)
// read these projections instead of issuing parallel queries, so the gauge
// surface and `GET /api/v1/deployment/stats` cannot drift (one window rule).
pub(crate) const TELEMETRY_WINDOW: Duration = Duration::minutes(15);
const DEPLOYMENT_RESOURCE: &str = "deployment";
const TRAFFIC_PARTIAL: &str = "TRAFFIC_PARTIAL";
const APP_SESSION_DATA_INVALID: &str = "APP_SESSION_DATA_INVALID";

/// Build the authorized, secret-safe deployment statistics projection.
///
/// # Errors
/// Returns `FORBIDDEN` without deployment read authority and `UNAVAILABLE`
/// when no database is attached. Database failures are logged server-side and
/// returned as a generic internal error.
pub async fn stats(
    state: &AppState,
    auth: &AuthContext,
    authz: &Authorizer,
) -> ApiResult<DeploymentStats> {
    auth.require_scope(crate::authn::store::SCOPE_DEPLOYMENT_READ)?;
    authz.require(Action::Read, &Resource::new(DEPLOYMENT_RESOURCE))?;
    let pool = state.db.as_ref().ok_or_else(|| {
        ApiError::from(libredev_common::Error::unavailable(
            "Deployment statistics need the control-plane database.",
        ))
    })?;

    let collected_at = Utc::now();
    let aggregated_from = collected_at - TELEMETRY_WINDOW;
    let workspace_rows = workspace_rows(pool).await?;
    let status_counts = project_workspaces(workspace_rows);
    let connection = connection_rows(pool, aggregated_from, collected_at).await?;
    let latency = latency_rows(pool, aggregated_from, collected_at).await?;
    let (apps, app_warning) = app_rows(pool, aggregated_from, collected_at).await?;

    let mut warnings = BTreeSet::new();
    if connection.traffic_partial {
        warnings.insert(TRAFFIC_PARTIAL.to_owned());
    }
    if let Some(warning) = app_warning {
        warnings.insert(warning);
    }
    let degraded = !warnings.is_empty();
    let session_count = SessionCountDeploymentStats {
        apps,
        ssh: connection.methods.get("ssh").copied().unwrap_or(0),
        reconnecting_pty: connection
            .methods
            .get("reconnecting_pty")
            .copied()
            .unwrap_or(0),
        workspace_app: connection
            .methods
            .get("workspace_app")
            .copied()
            .unwrap_or(0),
        port_forwarding: connection
            .methods
            .get("port_forwarding")
            .copied()
            .unwrap_or(0),
        tunnel: connection.methods.get("tunnel").copied().unwrap_or(0),
        total: connection.total,
    };

    Ok(DeploymentStats {
        aggregated_from,
        collected_at,
        next_update_at: collected_at,
        workspaces: WorkspaceDeploymentStats {
            pending: status_counts.get("pending").copied().unwrap_or(0),
            building: ["starting", "stopping", "deleting", "canceling"]
                .iter()
                .map(|status| status_counts.get(*status).copied().unwrap_or(0))
                .sum(),
            running: status_counts.get("running").copied().unwrap_or(0),
            failed: status_counts.get("failed").copied().unwrap_or(0),
            stopped: status_counts.get("stopped").copied().unwrap_or(0),
            status_counts,
            connection_latency_ms: latency,
            rx_bytes: connection.rx_bytes,
            tx_bytes: connection.tx_bytes,
            traffic_partial: connection.traffic_partial,
        },
        session_count,
        degraded,
        warnings: warnings.into_iter().collect(),
    })
}

#[derive(Debug)]
// `pub(crate)` seam: reused verbatim by `crate::metrics::collectors` (no
// second workspace-status aggregation). Opaque outside this module.
pub(crate) struct WorkspaceRow {
    transition: Option<String>,
    job_status: Option<String>,
}

pub(crate) async fn workspace_rows(pool: &PgPool) -> ApiResult<Vec<WorkspaceRow>> {
    let rows = sqlx::query(
        r#"WITH latest AS (
               SELECT b.transition::text AS transition, j.status::text AS job_status,
                      row_number() OVER (
                          PARTITION BY w.id ORDER BY b.build_number DESC
                      ) AS rn
               FROM workspaces w
               LEFT JOIN workspace_builds b ON b.workspace_id = w.id
               LEFT JOIN provisioner_jobs j ON j.id = b.job_id
               WHERE w.deleted_at IS NULL AND w.is_prebuild = false
           )
           SELECT transition, job_status FROM latest WHERE rn = 1"#,
    )
    .fetch_all(pool)
    .await
    .map_err(|error| internal("deployment workspace stats", error))?;
    rows.into_iter()
        .map(|row| {
            Ok(WorkspaceRow {
                transition: row
                    .try_get("transition")
                    .map_err(|error| internal("deployment workspace stats", error))?,
                job_status: row
                    .try_get("job_status")
                    .map_err(|error| internal("deployment workspace stats", error))?,
            })
        })
        .collect()
}

/// Decode through the same wire enums used by the public API. This keeps the
/// projection independent of `builds::store`, whose crate-private module is
/// unavailable when this file is path-included by an integration-test shim.
fn parse_job_status(raw: &str) -> JobStatus {
    serde_json::from_value(Value::String(raw.to_owned())).unwrap_or(JobStatus::Unknown)
}

fn parse_transition(raw: &str) -> Transition {
    serde_json::from_value(Value::String(raw.to_owned())).unwrap_or(Transition::Unknown)
}

// `pub(crate)` seam: the metrics workspace-stat collector exports this
// exact status vocabulary (same wire enums, same zeroes) instead of
// re-deriving lifecycle states.
pub(crate) fn project_workspaces(rows: Vec<WorkspaceRow>) -> BTreeMap<String, i64> {
    let mut status_counts = BTreeMap::new();
    for status in [
        WorkspaceStatus::Pending,
        WorkspaceStatus::Starting,
        WorkspaceStatus::Running,
        WorkspaceStatus::Stopping,
        WorkspaceStatus::Stopped,
        WorkspaceStatus::Deleting,
        WorkspaceStatus::Deleted,
        WorkspaceStatus::Failed,
        WorkspaceStatus::Canceling,
        WorkspaceStatus::Canceled,
    ] {
        status_counts.insert(status.to_string(), 0);
    }
    for row in rows {
        let status = match (row.transition.as_deref(), row.job_status.as_deref()) {
            (None, None) => WorkspaceStatus::Pending,
            (Some(transition), Some(job_status)) => {
                convert_workspace_status(parse_job_status(job_status), parse_transition(transition))
            }
            _ => WorkspaceStatus::Failed,
        };
        *status_counts.entry(status.to_string()).or_default() += 1;
    }
    status_counts
}

#[derive(Debug, Default)]
// `pub(crate)` seam: `crate::metrics::collectors` exports `methods`
// directly; the traffic/latency bookkeeping stays module-private.
pub(crate) struct ConnectionStats {
    pub(crate) methods: BTreeMap<String, i64>,
    total: i64,
    rx_samples: i64,
    rx_missing: i64,
    rx_total: i64,
    tx_samples: i64,
    tx_missing: i64,
    tx_total: i64,
    traffic_partial: bool,
    rx_bytes: Option<i64>,
    tx_bytes: Option<i64>,
}

// `pub(crate)` seam: reused verbatim by `crate::metrics::collectors` on the
// same `TELEMETRY_WINDOW` (no parallel connection-log query).
pub(crate) async fn connection_rows(
    pool: &PgPool,
    from: chrono::DateTime<Utc>,
    to: chrono::DateTime<Utc>,
) -> ApiResult<ConnectionStats> {
    let rows = sqlx::query(
        r#"SELECT method,
                  count(*)::bigint AS count,
                  (count(*) FILTER (WHERE rx_bytes IS NOT NULL AND rx_bytes >= 0))::bigint AS rx_samples,
                  (count(*) FILTER (WHERE rx_bytes IS NULL OR rx_bytes < 0))::bigint AS rx_missing,
                  COALESCE(sum(rx_bytes) FILTER (WHERE rx_bytes >= 0), 0)::bigint AS rx_total,
                  (count(*) FILTER (WHERE tx_bytes IS NOT NULL AND tx_bytes >= 0))::bigint AS tx_samples,
                  (count(*) FILTER (WHERE tx_bytes IS NULL OR tx_bytes < 0))::bigint AS tx_missing,
                  COALESCE(sum(tx_bytes) FILTER (WHERE tx_bytes >= 0), 0)::bigint AS tx_total
           FROM connection_logs
           WHERE connect_time >= $1 AND connect_time < $2
           GROUP BY method"#,
    )
    .bind(from)
    .bind(to)
    .fetch_all(pool)
    .await
    .map_err(|error| internal("deployment connection stats", error))?;
    let mut stats = ConnectionStats::default();
    for row in rows {
        let method: String = row
            .try_get("method")
            .map_err(|error| internal("deployment connection stats", error))?;
        let count: i64 = row
            .try_get("count")
            .map_err(|error| internal("deployment connection stats", error))?;
        *stats.methods.entry(method).or_default() += count;
        stats.total += count;
        let rx_samples: i64 = row
            .try_get("rx_samples")
            .map_err(|error| internal("deployment connection stats", error))?;
        let rx_missing: i64 = row
            .try_get("rx_missing")
            .map_err(|error| internal("deployment connection stats", error))?;
        let rx_total: i64 = row
            .try_get("rx_total")
            .map_err(|error| internal("deployment connection stats", error))?;
        let tx_samples: i64 = row
            .try_get("tx_samples")
            .map_err(|error| internal("deployment connection stats", error))?;
        let tx_missing: i64 = row
            .try_get("tx_missing")
            .map_err(|error| internal("deployment connection stats", error))?;
        let tx_total: i64 = row
            .try_get("tx_total")
            .map_err(|error| internal("deployment connection stats", error))?;
        stats.rx_samples += rx_samples;
        stats.rx_missing += rx_missing;
        stats.rx_total += rx_total;
        stats.tx_samples += tx_samples;
        stats.tx_missing += tx_missing;
        stats.tx_total += tx_total;
    }
    stats.rx_bytes = (stats.rx_samples > 0).then_some(stats.rx_total);
    stats.tx_bytes = (stats.tx_samples > 0).then_some(stats.tx_total);
    stats.traffic_partial = stats.rx_missing > 0 || stats.tx_missing > 0;
    Ok(stats)
}

// `pub(crate)` seam: reused verbatim by `crate::metrics::collectors`
// (percentiles over the same positive-latency samples, same omissions).
pub(crate) async fn latency_rows(
    pool: &PgPool,
    from: chrono::DateTime<Utc>,
    to: chrono::DateTime<Utc>,
) -> ApiResult<WorkspaceConnectionLatencyMs> {
    let row = sqlx::query(
        r#"SELECT
               PERCENTILE_CONT(0.5) WITHIN GROUP (ORDER BY latency_ms) AS p50,
               PERCENTILE_CONT(0.95) WITHIN GROUP (ORDER BY latency_ms) AS p95
           FROM agent_stats
           WHERE created_at >= $1 AND created_at < $2 AND latency_ms > 0"#,
    )
    .bind(from)
    .bind(to)
    .fetch_one(pool)
    .await
    .map_err(|error| internal("deployment latency stats", error))?;
    Ok(WorkspaceConnectionLatencyMs {
        p50: row
            .try_get("p50")
            .map_err(|error| internal("deployment latency stats", error))?,
        p95: row
            .try_get("p95")
            .map_err(|error| internal("deployment latency stats", error))?,
    })
}

// `pub(crate)` seam: reused verbatim by `crate::metrics::collectors`,
// including the `Option<String>` invalid-data marker (labels are already
// validated `host:port` keys here, so the gauge set is label-safe).
pub(crate) async fn app_rows(
    pool: &PgPool,
    from: chrono::DateTime<Utc>,
    to: chrono::DateTime<Utc>,
) -> ApiResult<(BTreeMap<String, SessionCountApp>, Option<String>)> {
    let rows = sqlx::query(
        r#"WITH latest AS (
               SELECT agent_id, apps_session_count,
                      row_number() OVER (
                          PARTITION BY agent_id ORDER BY created_at DESC, id DESC
                      ) AS rn
               FROM agent_stats
               WHERE created_at >= $1 AND created_at < $2
           )
           SELECT apps_session_count FROM latest WHERE rn = 1"#,
    )
    .bind(from)
    .bind(to)
    .fetch_all(pool)
    .await
    .map_err(|error| internal("deployment app session stats", error))?;
    let mut totals = BTreeMap::<String, i64>::new();
    let mut invalid = false;
    for row in rows {
        let value: Value = row
            .try_get("apps_session_count")
            .map_err(|error| internal("deployment app session stats", error))?;
        let Some(entries) = value.as_object() else {
            invalid = true;
            continue;
        };
        for (label, count) in entries {
            let Some(count) = count.as_u64().and_then(|count| i64::try_from(count).ok()) else {
                invalid = true;
                continue;
            };
            if !safe_app_label(label) {
                invalid = true;
                continue;
            }
            let next = totals
                .get(label)
                .copied()
                .unwrap_or(0)
                .saturating_add(count);
            totals.insert(label.clone(), next);
        }
    }
    let apps = totals
        .into_iter()
        .map(|(label, count)| {
            (
                label.clone(),
                SessionCountApp {
                    count,
                    display_name: label,
                    family: None,
                    icon: None,
                },
            )
        })
        .collect();
    Ok((apps, invalid.then(|| APP_SESSION_DATA_INVALID.to_owned())))
}

fn safe_app_label(label: &str) -> bool {
    if label.is_empty() || label.len() > 255 || label.contains(['@', '/', '?', '#']) {
        return false;
    }
    let Some((host, port)) = label.rsplit_once(':') else {
        return false;
    };
    !host.is_empty()
        && host.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_' | b':' | b'[' | b']')
        })
        && port.parse::<u16>().is_ok_and(|port| port > 0)
}

fn internal(context: &str, error: sqlx::Error) -> ApiError {
    tracing::warn!(%error, context, "deployment statistics query failed");
    ApiError::from(libredev_common::Error::internal(
        "The deployment statistics request could not be completed.",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_workspace_projection_is_zero_not_fabricated_activity() {
        let counts = project_workspaces(Vec::new());
        assert_eq!(counts["pending"], 0);
        assert_eq!(counts["running"], 0);
        assert_eq!(counts["stopped"], 0);
    }

    #[test]
    fn latest_build_status_is_rollups_and_all_status_counts() {
        let rows = vec![
            WorkspaceRow {
                transition: Some("start".to_owned()),
                job_status: Some("running".to_owned()),
            },
            WorkspaceRow {
                transition: Some("stop".to_owned()),
                job_status: Some("succeeded".to_owned()),
            },
            WorkspaceRow {
                transition: Some("start".to_owned()),
                job_status: Some("failed".to_owned()),
            },
            WorkspaceRow {
                transition: None,
                job_status: None,
            },
        ];
        let counts = project_workspaces(rows);
        assert_eq!(counts["pending"], 1);
        // A running start job is still starting; only a succeeded start is
        // running. This matches both the shared mapper and Coder's rollup.
        assert_eq!(counts["starting"], 1);
        assert_eq!(counts["running"], 0);
        assert_eq!(counts["failed"], 1);
        assert_eq!(counts["stopped"], 1);
    }

    #[test]
    fn app_labels_are_constrained_to_host_port_facts() {
        assert!(safe_app_label("localhost:8080"));
        assert!(safe_app_label("[::1]:8080"));
        assert!(!safe_app_label("https://user:pass@example.test:443"));
        assert!(!safe_app_label("bad label:80"));
        assert!(!safe_app_label("example.test:not-a-port"));
    }
}
