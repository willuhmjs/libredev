//! `GET /insights/usage`: the monitoring page summary
//! (`site/src/lib/api/queries/directories.ts` `insightsQueryOptions`,
//! rendered by `routes/(app)/monitoring/+page.svelte`).
//!
//! Every number is a real aggregate over the baseline schema:
//!
//! - `workspace_count`: live, non-prebuild `workspaces` rows.
//! - `active_user_count`: distinct users with activity in the period from
//!   any of `workspace_builds` (initiator), `workspace_agents`
//!   (`last_connected_at`, walked back to the owning workspace),
//!   `connection_logs`, or `users.last_seen_at`.
//!
//! The Core DAU, user-activity, latency, template, and user-status reports
//! live in [`reports`]. They use the recorded activity, agent, app, build, and
//! status tables directly; no synthetic metrics are introduced.

pub mod deployment;
mod reports;
#[allow(unused_imports)]
pub use reports::{
    DauQuery, DausResponse, ReportQuery, TemplateInsightsResponse, TemplateQuery,
    UserActivityResponse, UserLatencyResponse, UserStatusCountsResponse, UserStatusQuery, daus,
    templates, user_activity, user_latency, user_status_counts,
};

use axum::{
    Json,
    extract::{Query, State},
};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use serde::{Deserialize, Serialize};
use sqlx::Row as _;
use uuid::Uuid;

use crate::{
    ApiError, ApiResult, AppState,
    authn::AuthContext,
    authorization::{Action, Authorizer, Resource, resources},
};

/// Deployment-wide usage is administrative telemetry, not a general `read`
/// grant. Keep the resource spelling aligned with Coder's deployment-config
/// permission while leaving the shared resource catalog unchanged.
const DEPLOYMENT_CONFIG_RESOURCE: &str = "deployment_config";

/// Period length when the caller sends no `offset`/`width_days`: the last
/// 30 days, matching the Coder insights default window the UI copy
/// assumes.
const DEFAULT_PERIOD_DAYS: i64 = 30;
/// Longest period accepted in a single call.
const MAX_PERIOD_DAYS: i64 = 365;

/// Query parameters. `offset` is the period start (RFC 3339); the period
/// is `[offset, offset + width_days)`. Without `offset` the period ends
/// now.
#[derive(Debug, Deserialize)]
pub struct InsightsQuery {
    /// Period start, RFC 3339 (for example `2026-11-01T00:00:00Z`).
    pub offset: Option<String>,
    /// Period length in days, `1..=365`; default 30.
    pub width_days: Option<String>,
    /// Restrict every source to this organization.
    pub organization_id: Option<String>,
}

/// Response body; matches the frontend `InsightsSummary` type.
#[derive(Debug, Clone, Serialize)]
pub struct InsightsSummary {
    /// Period start.
    pub period_start: DateTime<Utc>,
    /// Period end (exclusive in every aggregate).
    pub period_end: DateTime<Utc>,
    /// Distinct users with workspace activity in the period.
    pub active_user_count: i64,
    /// Live non-prebuild workspaces (current state, not period-scoped:
    /// the schema records no workspace-deletion history to rewind).
    pub workspace_count: i64,
}

/// `GET /insights/usage`.
///
/// # Errors
///
/// Returns `VALIDATION_FAILED` for bad parameters, `FORBIDDEN` for a token
/// without `read`, without `deployment_config:read`, or without access to an
/// explicitly requested organization, and `UNAVAILABLE` without a database.
pub async fn usage(
    State(state): State<AppState>,
    auth: AuthContext,
    authz: Authorizer,
    Query(query): Query<InsightsQuery>,
) -> ApiResult<Json<InsightsSummary>> {
    auth.require_scope("read")?;
    authz.require(Action::Read, &Resource::new(DEPLOYMENT_CONFIG_RESOURCE))?;
    let pool = super::pool(&state)?;

    let width_days = match query.width_days.as_deref() {
        Some(raw) => {
            let parsed = raw
                .parse::<i64>()
                .map_err(|_| super::validation("width_days", "expected an integer"))?;
            if !(1..=MAX_PERIOD_DAYS).contains(&parsed) {
                return Err(super::validation(
                    "width_days",
                    format!("must be between 1 and {MAX_PERIOD_DAYS}"),
                ));
            }
            parsed
        }
        None => DEFAULT_PERIOD_DAYS,
    };
    let period_start = match query.offset.as_deref() {
        Some(raw) => Some(DateTime::parse_from_rfc3339(raw).map_or_else(
            |_| {
                Err(super::validation(
                    "offset",
                    "expected an RFC 3339 timestamp",
                ))
            },
            |time| Ok::<_, ApiError>(time.with_timezone(&Utc)),
        )?),
        None => None,
    };
    let (period_start, period_end) = if let Some(start) = period_start {
        (start, start + ChronoDuration::days(width_days))
    } else {
        let end = Utc::now();
        (end - ChronoDuration::days(width_days), end)
    };
    let organization_id = query
        .organization_id
        .as_deref()
        .filter(|raw| !raw.trim().is_empty())
        .map(|raw| {
            Uuid::parse_str(raw)
                .map_err(|_| super::validation("organization_id", "expected a UUID"))
        })
        .transpose()?;
    if let Some(organization_id) = organization_id {
        authz.require(
            Action::Read,
            &Resource::new(resources::ORGANIZATION)
                .with_id(organization_id)
                .in_org(organization_id),
        )?;
    }

    let workspace_count = workspace_count(pool, organization_id).await?;
    let active_user_count =
        active_user_count(pool, period_start, period_end, organization_id).await?;
    Ok(Json(InsightsSummary {
        period_start,
        period_end,
        active_user_count,
        workspace_count,
    }))
}

async fn workspace_count(
    pool: &sqlx::PgPool,
    organization_id: Option<Uuid>,
) -> Result<i64, ApiError> {
    let sql = if organization_id.is_some() {
        "SELECT count(*) AS count FROM workspaces \
          WHERE deleted_at IS NULL AND is_prebuild = FALSE \
            AND organization_id = $1"
    } else {
        "SELECT count(*) AS count FROM workspaces \
          WHERE deleted_at IS NULL AND is_prebuild = FALSE"
    };
    let mut statement = sqlx::query(sql);
    if let Some(organization_id) = organization_id {
        statement = statement.bind(organization_id);
    }
    let row = statement
        .fetch_one(pool)
        .await
        .map_err(|error| super::internal("workspace count", &error))?;
    row.try_get::<i64, _>("count")
        .map_err(|error| super::internal("workspace count", &error))
}

/// Distinct users with activity in `[start, end)`. Four sources are
/// unioned so a user counts once no matter how they showed up; the
/// organization filter (when set) applies inside every source.
async fn active_user_count(
    pool: &sqlx::PgPool,
    start: DateTime<Utc>,
    end: DateTime<Utc>,
    organization_id: Option<Uuid>,
) -> Result<i64, ApiError> {
    let (org_builds, org_logs, org_users) = if organization_id.is_some() {
        (
            " AND w.organization_id = $3",
            " AND cl.organization_id = $3",
            " AND EXISTS (SELECT 1 FROM organization_members om \
              WHERE om.user_id = u.id AND om.organization_id = $3)",
        )
    } else {
        ("", "", "")
    };
    // `workspace_agents` rows belong to a build's resources through the
    // job id: agent -> workspace_resources -> build job -> workspace.
    let org_agents = if organization_id.is_some() {
        " AND w.organization_id = $3"
    } else {
        ""
    };
    let sql = format!(
        "SELECT count(DISTINCT uid) AS count FROM ( \
            SELECT b.initiator_id AS uid \
              FROM workspace_builds b \
              JOIN workspaces w ON w.id = b.workspace_id \
             WHERE b.created_at >= $1 AND b.created_at < $2{org_builds} \
            UNION \
            SELECT w.owner_id AS uid \
              FROM workspace_agents a \
              JOIN workspace_resources r ON r.id = a.resource_id \
              JOIN workspace_builds b ON b.job_id = r.job_id \
              JOIN workspaces w ON w.id = b.workspace_id \
             WHERE a.deleted_at IS NULL \
               AND a.last_connected_at >= $1 AND a.last_connected_at < $2{org_agents} \
            UNION \
            SELECT cl.user_id AS uid \
              FROM connection_logs cl \
             WHERE cl.connect_time >= $1 AND cl.connect_time < $2{org_logs} \
            UNION \
            SELECT u.id AS uid \
              FROM users u \
             WHERE u.deleted_at IS NULL \
               AND u.last_seen_at >= $1 AND u.last_seen_at < $2{org_users} \
         ) active"
    );
    let mut statement = sqlx::query(sqlx::AssertSqlSafe(sql)).bind(start).bind(end);
    if let Some(organization_id) = organization_id {
        statement = statement.bind(organization_id);
    }
    let row = statement
        .fetch_one(pool)
        .await
        .map_err(|error| super::internal("active user count", &error))?;
    row.try_get::<i64, _>("count")
        .map_err(|error| super::internal("active user count", &error))
}
