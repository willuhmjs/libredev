//! Coder Core insights reports backed by the baseline relational schema.
//!
//! The aggregates in this module deliberately describe what is recorded:
//! closed connection/app sessions contribute their observed duration,
//! `agent_stats` contributes connection/latency samples, and build parameter
//! rows contribute non-sensitive parameter usage. No synthetic latency or
//! activity values are filled in when a source has no samples.
//!
//! End-user attribution follows the connection-audit lifecycle (migration
//! `0054_connection_audit_lifecycle`): `connection_logs.user_id` is the *end
//! user* or NULL for an unknown end user. The per-user reports group
//! NULL-tolerantly (`LEFT JOIN users`), so unknown rows are emitted as one
//! explicit `user_id: null` bucket with `username`/`avatar_url` also null —
//! never re-attributed to the workspace owner, never merged into a named
//! row. Unknown rows are audit content: they are only emitted for callers
//! with an `audit_log` read grant (site-wide, or organization-scoped when
//! the report is pinned to that organization), mirroring the connection-log
//! read boundary. Count-style reports (DAUs, template `active_users`)
//! deliberately keep `COUNT DISTINCT user_id`, which skips NULL: unknown
//! activity is not a distinct user. Named rows are wire-identical to the
//! pre-0054 projection.

use std::collections::{BTreeMap, BTreeSet};

use axum::{
    Json,
    extract::{Query, State},
};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::{PgPool, Row as _, postgres::PgRow};
use uuid::Uuid;

use crate::{
    ApiError, ApiResult, AppState,
    authn::AuthContext,
    authorization::{Action, Authorizer, Resource, resources},
};

use super::super::{internal, pool, validation};
use super::DEPLOYMENT_CONFIG_RESOURCE;

const MAX_PERIOD_DAYS: i64 = 365;
const DAU_DEFAULT_DAYS: i64 = 60;
const STATUS_DEFAULT_DAYS: i64 = 60;

#[derive(Debug, Clone, Serialize)]
pub struct DauEntry {
    pub date: String,
    pub amount: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct DausResponse {
    pub entries: Vec<DauEntry>,
    pub tz_hour_offset: i32,
}

/// One row of the user-activity report. Attribution follows 0054
/// connection-audit semantics: `user_id` is the *end user* or `None` for an
/// unknown end user, whose seconds stay in their own `null` bucket (no
/// owner fallback). `username`/`avatar_url` are `None` exactly when no
/// `users` row backs the attribution — null for unknown end users, and for
/// an attributed id whose user row is gone (deleted user). Wire-identical
/// for named rows; unknown rows serialize as explicit JSON nulls.
#[derive(Debug, Clone, Serialize)]
pub struct UserActivity {
    pub template_ids: Vec<Uuid>,
    pub user_id: Option<Uuid>,
    pub username: Option<String>,
    pub avatar_url: Option<String>,
    pub seconds: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct UserActivityReport {
    pub start_time: DateTime<Utc>,
    pub end_time: DateTime<Utc>,
    pub template_ids: Vec<Uuid>,
    pub users: Vec<UserActivity>,
}

#[derive(Debug, Clone, Serialize)]
pub struct UserActivityResponse {
    pub report: UserActivityReport,
}

#[derive(Debug, Clone, Serialize)]
pub struct ConnectionLatency {
    pub p50: f64,
    pub p95: f64,
}

/// One row of the user-latency report, with the same 0054 attribution
/// contract as [`UserActivity`]: `user_id: None` is an unknown end user
/// keeping its own percentile bucket, never the workspace owner.
/// `agent_stats.user_id` carries owner semantics on the usage/metrics lane
/// (out of the connection-audit scope), so unknown latency samples cannot
/// exist today; the grouping tolerates NULL so the projection stays honest
/// if the source ever gains nullable attribution.
#[derive(Debug, Clone, Serialize)]
pub struct UserLatency {
    pub template_ids: Vec<Uuid>,
    pub user_id: Option<Uuid>,
    pub username: Option<String>,
    pub avatar_url: Option<String>,
    pub latency_ms: ConnectionLatency,
}

#[derive(Debug, Clone, Serialize)]
pub struct UserLatencyReport {
    pub start_time: DateTime<Utc>,
    pub end_time: DateTime<Utc>,
    pub template_ids: Vec<Uuid>,
    pub users: Vec<UserLatency>,
}

#[derive(Debug, Clone, Serialize)]
pub struct UserLatencyResponse {
    pub report: UserLatencyReport,
}

#[derive(Debug, Clone, Serialize)]
pub struct TemplateAppUsage {
    pub template_ids: Vec<Uuid>,
    pub method: String,
    pub display_name: String,
    pub slug: String,
    pub icon: String,
    pub seconds: i64,
    pub times_used: i64,
    #[serde(skip_serializing_if = "is_false")]
    pub seconds_is_upper_bound: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct TemplateParameterValue {
    pub value: String,
    pub count: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct TemplateParameterUsage {
    pub template_ids: Vec<Uuid>,
    pub display_name: String,
    pub name: String,
    #[serde(rename = "type")]
    pub parameter_type: String,
    pub description: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub options: Vec<Value>,
    pub values: Vec<TemplateParameterValue>,
}

#[derive(Debug, Clone, Serialize)]
pub struct TemplateInsightsReport {
    pub start_time: DateTime<Utc>,
    pub end_time: DateTime<Utc>,
    pub template_ids: Vec<Uuid>,
    pub active_users: i64,
    pub usage_total_seconds: i64,
    pub apps_usage: Vec<TemplateAppUsage>,
    pub parameters_usage: Vec<TemplateParameterUsage>,
}

#[derive(Debug, Clone, Serialize)]
pub struct TemplateInsightsIntervalReport {
    pub start_time: DateTime<Utc>,
    pub end_time: DateTime<Utc>,
    pub template_ids: Vec<Uuid>,
    pub interval: String,
    pub active_users: i64,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct TemplateInsightsResponse {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub report: Option<TemplateInsightsReport>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub interval_reports: Vec<TemplateInsightsIntervalReport>,
}

fn is_false(value: &bool) -> bool {
    !*value
}

#[derive(Debug, Clone, Serialize)]
pub struct UserStatusChangeCount {
    pub date: DateTime<Utc>,
    pub count: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct UserStatusCountsResponse {
    pub status_counts: BTreeMap<String, Vec<UserStatusChangeCount>>,
}

#[derive(Debug, Deserialize)]
pub struct DauQuery {
    pub start_time: Option<String>,
    pub end_time: Option<String>,
    pub tz_offset: Option<i32>,
    pub organization_id: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct ReportQuery {
    pub start_time: Option<String>,
    pub end_time: Option<String>,
    pub template_ids: Option<String>,
    pub organization_id: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct TemplateQuery {
    pub start_time: Option<String>,
    pub end_time: Option<String>,
    pub template_ids: Option<String>,
    pub organization_id: Option<String>,
    pub interval: Option<String>,
    pub sections: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct UserStatusQuery {
    pub start_time: Option<String>,
    pub end_time: Option<String>,
    pub timezone: Option<String>,
    pub tz_offset: Option<i32>,
    pub organization_id: Option<String>,
}

fn forbidden() -> ApiError {
    ApiError::from(libredev_common::Error::forbidden(
        "You do not have permission to perform this action.",
    ))
}

fn not_found() -> ApiError {
    ApiError::from(libredev_common::Error::not_found())
}

fn parse_organization(raw: Option<&str>) -> Result<Option<Uuid>, ApiError> {
    raw.map(str::trim)
        .filter(|raw| !raw.is_empty())
        .map(|raw| {
            Uuid::parse_str(raw).map_err(|_| validation("organization_id", "expected a UUID"))
        })
        .transpose()
}

fn parse_template_ids(raw: Option<&str>) -> Result<Vec<Uuid>, ApiError> {
    let ids = raw
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|raw| !raw.is_empty())
        .map(|raw| {
            Uuid::parse_str(raw)
                .map_err(|_| validation("template_ids", "expected comma-separated UUIDs"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(ids
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect())
}

fn parse_time(raw: &str, field: &str) -> Result<DateTime<Utc>, ApiError> {
    DateTime::parse_from_rfc3339(raw)
        .map(|time| time.with_timezone(&Utc))
        .map_err(|_| validation(field, "expected an RFC 3339 timestamp"))
}

fn parse_window(
    start: Option<&str>,
    end: Option<&str>,
) -> Result<(DateTime<Utc>, DateTime<Utc>), ApiError> {
    let start = start.ok_or_else(|| validation("start_time", "required"))?;
    let end = end.ok_or_else(|| validation("end_time", "required"))?;
    let start = parse_time(start, "start_time")?;
    let end = parse_time(end, "end_time")?;
    if end < start {
        return Err(validation("end_time", "must not be before start_time"));
    }
    if end - start > ChronoDuration::days(MAX_PERIOD_DAYS) {
        return Err(validation(
            "end_time",
            format!("window must not exceed {MAX_PERIOD_DAYS} days"),
        ));
    }
    Ok((start, end))
}

fn parse_optional_window(
    start: Option<&str>,
    end: Option<&str>,
    default_days: i64,
) -> Result<(DateTime<Utc>, DateTime<Utc>), ApiError> {
    match (start, end) {
        (None, None) => {
            let end = Utc::now();
            Ok((end - ChronoDuration::days(default_days), end))
        }
        (Some(_), Some(_)) => parse_window(start, end),
        _ => Err(validation(
            "start_time",
            "start_time and end_time must be provided together",
        )),
    }
}

fn parse_offset(raw: Option<i32>) -> Result<i32, ApiError> {
    let offset = raw.unwrap_or(0);
    if !(-23..=23).contains(&offset) {
        return Err(validation("tz_offset", "must be between -23 and 23"));
    }
    Ok(offset)
}

fn parse_interval(raw: Option<&str>) -> Result<(i32, &'static str), ApiError> {
    match raw.unwrap_or_default().trim() {
        "" | "day" => Ok((1, "day")),
        "week" => Ok((7, "week")),
        _ => Err(validation("interval", "must be day or week")),
    }
}

fn parse_sections(raw: Option<&str>) -> Result<(bool, bool), ApiError> {
    let mut report = false;
    let mut interval_reports = false;
    for section in raw
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|section| !section.is_empty())
    {
        match section {
            "report" => report = true,
            "interval_reports" => interval_reports = true,
            _ => {
                return Err(validation(
                    "sections",
                    "must contain report or interval_reports",
                ));
            }
        }
    }
    Ok((report, interval_reports))
}

fn require_organization(authz: &Authorizer, organization: Option<Uuid>) -> Result<(), ApiError> {
    if let Some(organization) = organization {
        authz.require(
            Action::Read,
            &Resource::new(resources::ORGANIZATION)
                .with_id(organization)
                .in_org(organization),
        )?;
    }
    Ok(())
}

/// Whether the caller may see unknown-end-user rows (0054 `user_id IS
/// NULL`) in the per-user reports.
///
/// Unknown attribution is audit content, mirroring the connection-log read
/// boundary: plain members never see the NULL bucket, while holders of an
/// `audit_log` read grant do. The bare `audit_log` resource fires only on
/// site-level grants (org-scoped grants need `in_org`, per the shared
/// engine — same posture as the connection-log and audit resolvers), so a
/// site-wide auditor sees unknown rows in any report, and an
/// organization-scoped auditor sees them only when the report is pinned to
/// an organization they can audit. A deployment-wide report pinned to no
/// organization would pool unknowns across tenants, which is exactly what
/// site-wide scope is required for.
fn unknown_users_visible(authz: &Authorizer, organization: Option<Uuid>) -> bool {
    if authz
        .decision(Action::Read, &Resource::new(resources::AUDIT_LOG))
        .is_allow()
    {
        return true;
    }
    organization.is_some_and(|organization| {
        authz
            .decision(
                Action::Read,
                &Resource::new(resources::AUDIT_LOG).in_org(organization),
            )
            .is_allow()
    })
}

async fn require_template_access(
    pool: &PgPool,
    authz: &Authorizer,
    organization: Option<Uuid>,
    template_ids: &[Uuid],
) -> Result<Option<Vec<Uuid>>, ApiError> {
    if !template_ids.is_empty() {
        let rows = sqlx::query(
            "SELECT id, organization_id FROM templates \
             WHERE id = ANY($1) AND deleted_at IS NULL",
        )
        .bind(template_ids.to_vec())
        .fetch_all(pool)
        .await
        .map_err(|error| internal("insights template authorization", &error))?;
        if rows.len() != template_ids.len() {
            return Err(not_found());
        }
        for row in rows {
            let id = row
                .try_get::<Uuid, _>("id")
                .map_err(|error| internal("insights template authorization", &error))?;
            let template_organization = row
                .try_get::<Uuid, _>("organization_id")
                .map_err(|error| internal("insights template authorization", &error))?;
            if organization.is_some_and(|expected| expected != template_organization) {
                return Err(forbidden());
            }
            authz.require(
                Action::Read,
                &Resource::new(resources::TEMPLATE)
                    .with_id(id)
                    .in_org(template_organization),
            )?;
        }
        return Ok(Some(template_ids.to_vec()));
    }

    if let Some(organization) = organization {
        authz.require(
            Action::Read,
            &Resource::new(resources::TEMPLATE).in_org(organization),
        )?;
        return Ok(None);
    }

    // With no explicit organization or template filter, evaluate each live
    // template and pass only readable ids to the aggregate queries. This is
    // the database-authz equivalent of Coder's per-template insights scope.
    let rows = sqlx::query("SELECT id, organization_id FROM templates WHERE deleted_at IS NULL")
        .fetch_all(pool)
        .await
        .map_err(|error| internal("insights template authorization", &error))?;
    if rows.is_empty() {
        return Ok(Some(Vec::new()));
    }
    let mut allowed = Vec::new();
    for row in rows {
        let id = row
            .try_get::<Uuid, _>("id")
            .map_err(|error| internal("insights template authorization", &error))?;
        let template_organization = row
            .try_get::<Uuid, _>("organization_id")
            .map_err(|error| internal("insights template authorization", &error))?;
        if authz
            .decision(
                Action::Read,
                &Resource::new(resources::TEMPLATE)
                    .with_id(id)
                    .in_org(template_organization),
            )
            .is_allow()
        {
            allowed.push(id);
        }
    }
    if allowed.is_empty() {
        return Err(forbidden());
    }
    Ok(Some(allowed))
}

async fn validate_timezone(pool: &PgPool, timezone: &str) -> Result<(), ApiError> {
    sqlx::query("SELECT timezone($1, now())")
        .bind(timezone)
        .execute(pool)
        .await
        .map_err(|_| validation("timezone", "unknown IANA time zone"))?;
    Ok(())
}

fn uuid_array(row: &PgRow, column: &str) -> Result<Vec<Uuid>, ApiError> {
    row.try_get::<Option<Vec<Uuid>>, _>(column)
        .map(Option::unwrap_or_default)
        .map_err(|error| internal("insights response", &error))
}

fn report_template_ids(requested: &[Uuid], observed: BTreeSet<Uuid>) -> Vec<Uuid> {
    if requested.is_empty() {
        observed.into_iter().collect()
    } else {
        requested.to_vec()
    }
}

fn empty_interval_reports(
    start: DateTime<Utc>,
    end: DateTime<Utc>,
    days: i32,
    interval: &str,
    template_ids: &[Uuid],
) -> Vec<TemplateInsightsIntervalReport> {
    let mut reports = Vec::new();
    let mut cursor = start;
    while cursor < end {
        let interval_end = std::cmp::min(cursor + ChronoDuration::days(i64::from(days)), end);
        reports.push(TemplateInsightsIntervalReport {
            start_time: cursor,
            end_time: interval_end,
            template_ids: template_ids.to_vec(),
            interval: interval.to_owned(),
            active_users: 0,
        });
        cursor = interval_end;
    }
    reports
}

/// Closed connection/app sessions and agent connection samples are the only
/// activity evidence used here. Open sessions are intentionally excluded:
/// their final duration is not known yet.
///
/// Attribution posture per source branch (0054):
/// - `connection_logs`: `user_id` is the end user or NULL (unknown). NULL
///   rows deliberately flow through to the per-user grouping, where they
///   form the auditor-visible unknown bucket, and are skipped by the
///   count-style reports' `COUNT DISTINCT user_id`.
/// - `workspace_app_stats`: the named-user filter stays as-is. NULL-user
///   app rows predate the connection-audit contract and stay outside every
///   aggregate (rows and totals alike), keeping recorded totals stable.
/// - `agent_stats`: usage/metrics lane with deliberate owner semantics
///   (out of the connection-audit scope); its rows always group under the
///   recorded (owner) id.
const ACTIVITY_CTE: &str = r#"
WITH params AS (
    SELECT $1::timestamptz AS start,
           $2::timestamptz AS end,
           $3::uuid[] AS template_ids,
           $4::uuid AS organization_id
),
activity AS (
    SELECT cl.user_id, w.template_id, w.organization_id,
           cl.connect_time AS started_at,
           cl.disconnect_time AS ended_at,
           GREATEST(0, EXTRACT(EPOCH FROM (cl.disconnect_time - cl.connect_time)))::bigint AS seconds,
           cl.method, ''::text AS slug
    FROM connection_logs cl
    JOIN workspaces w ON w.id = cl.workspace_id
    CROSS JOIN params p
    WHERE cl.disconnect_time IS NOT NULL
      AND cl.connect_time >= p.start AND cl.disconnect_time <= p.end
      AND (p.organization_id IS NULL OR w.organization_id = p.organization_id)
      AND (p.template_ids = '{}'::uuid[] OR w.template_id = ANY(p.template_ids))
    UNION ALL
    SELECT was.user_id, w.template_id, w.organization_id,
           was.session_started_at, was.session_ended_at,
           GREATEST(0, EXTRACT(EPOCH FROM (was.session_ended_at - was.session_started_at)))::bigint,
           COALESCE(was.access_method, ''), COALESCE(was.slug_or_port, '')
    FROM workspace_app_stats was
    JOIN workspaces w ON w.id = was.workspace_id
    CROSS JOIN params p
    WHERE was.user_id IS NOT NULL AND was.session_ended_at IS NOT NULL
      AND was.session_started_at >= p.start AND was.session_ended_at <= p.end
      AND (p.organization_id IS NULL OR w.organization_id = p.organization_id)
      AND (p.template_ids = '{}'::uuid[] OR w.template_id = ANY(p.template_ids))
    UNION ALL
    SELECT s.user_id, w.template_id, w.organization_id,
           s.created_at, s.created_at, 0::bigint, 'agent', ''
    FROM agent_stats s
    JOIN workspaces w ON w.id = s.workspace_id
    CROSS JOIN params p
    WHERE s.connections > 0
      AND s.created_at >= p.start AND s.created_at < p.end
      AND (p.organization_id IS NULL OR w.organization_id = p.organization_id)
      AND (p.template_ids = '{}'::uuid[] OR w.template_id = ANY(p.template_ids))
)
"#;

const APP_ACTIVITY_CTE: &str = r#"
WITH params AS (
    SELECT $1::timestamptz AS start,
           $2::timestamptz AS end,
           $3::uuid[] AS template_ids,
           $4::uuid AS organization_id
),
app_activity AS (
    SELECT was.user_id, w.template_id, w.organization_id,
           was.session_started_at, was.session_ended_at,
           GREATEST(0, EXTRACT(EPOCH FROM (was.session_ended_at - was.session_started_at)))::bigint AS seconds,
           COALESCE(was.access_method, '') AS method,
           COALESCE(was.slug_or_port, '') AS slug
    FROM workspace_app_stats was
    JOIN workspaces w ON w.id = was.workspace_id
    CROSS JOIN params p
    WHERE was.user_id IS NOT NULL AND was.session_ended_at IS NOT NULL
      AND was.session_started_at >= p.start AND was.session_ended_at <= p.end
      AND (p.organization_id IS NULL OR w.organization_id = p.organization_id)
      AND (p.template_ids = '{}'::uuid[] OR w.template_id = ANY(p.template_ids))
)
"#;

const LATENCY_CTE: &str = r#"
WITH params AS (
    SELECT $1::timestamptz AS start,
           $2::timestamptz AS end,
           $3::uuid[] AS template_ids,
           $4::uuid AS organization_id
),
latency AS (
    SELECT s.user_id, s.template_id, s.latency_ms
    FROM agent_stats s
    JOIN workspaces w ON w.id = s.workspace_id
    CROSS JOIN params p
    WHERE s.latency_ms IS NOT NULL AND s.latency_ms >= 0
      AND s.created_at >= p.start AND s.created_at < p.end
      AND (p.organization_id IS NULL OR w.organization_id = p.organization_id)
      AND (p.template_ids = '{}'::uuid[] OR s.template_id = ANY(p.template_ids))
)
"#;

const PARAMETER_CTE: &str = r#"
WITH params AS (
    SELECT $1::timestamptz AS start,
           $2::timestamptz AS end,
           $3::uuid[] AS template_ids,
           $4::uuid AS organization_id
),
parameter_usage AS (
    SELECT w.template_id, tvp.name, tvp.display_name, tvp.schema, p.value
    FROM workspace_build_parameters p
    JOIN workspace_builds b ON b.id = p.workspace_build_id
    JOIN workspaces w ON w.id = b.workspace_id
    JOIN template_version_parameters tvp
      ON tvp.template_version_id = b.template_version_id AND tvp.name = p.name
    CROSS JOIN params params
    WHERE b.created_at >= params.start AND b.created_at < params.end
      AND (params.organization_id IS NULL OR w.organization_id = params.organization_id)
      AND (params.template_ids = '{}'::uuid[] OR w.template_id = ANY(params.template_ids))
      AND COALESCE(
          (tvp.schema -> 'x-libredev' ->> 'sensitive')::boolean,
          (tvp.schema ->> 'sensitive')::boolean,
          false
      ) = false
)
"#;

const USER_STATUS_SQL: &str = r#"
WITH params AS (
    SELECT $1::timestamptz AS start,
           $2::timestamptz AS end,
           $3::text AS timezone,
           $4::int AS tz_offset,
           $5::uuid AS organization_id
), local_bounds AS (
    SELECT p.*,
           CASE WHEN p.timezone = 'UTC'
                THEN timezone('UTC', p.start + make_interval(hours => p.tz_offset))
                ELSE timezone(p.timezone, p.start) END AS local_start,
           CASE WHEN p.timezone = 'UTC'
                THEN timezone('UTC', p.end + make_interval(hours => p.tz_offset))
                ELSE timezone(p.timezone, p.end) END AS local_end
    FROM params p
), days AS (
    SELECT generate_series(
        date_trunc('day', local_start),
        date_trunc('day', local_end),
        interval '1 day'
    ) AS local_day
    FROM local_bounds
), bounds AS (
    SELECT d.local_day,
           CASE WHEN p.timezone = 'UTC'
                THEN timezone('UTC', d.local_day - make_interval(hours => p.tz_offset))
                ELSE timezone(p.timezone, d.local_day) END AS day_start,
           CASE WHEN p.timezone = 'UTC'
                THEN timezone('UTC', d.local_day + interval '1 day' - make_interval(hours => p.tz_offset))
                ELSE timezone(p.timezone, d.local_day + interval '1 day') END AS day_end
    FROM days d CROSS JOIN local_bounds p
), history AS (
    SELECT id, user_id, new_status, changed_at FROM user_status_changes
    UNION ALL
    SELECT id, id, status, created_at FROM users
), scoped_users AS (
    SELECT u.id, u.status, u.created_at, u.deleted_at
    FROM users u CROSS JOIN params p
    WHERE NOT u.is_system
      AND (p.organization_id IS NULL OR EXISTS (
          SELECT 1 FROM organization_members om
          WHERE om.user_id = u.id AND om.organization_id = p.organization_id
      ))
), daily AS (
    SELECT b.local_day, b.day_start, b.day_end, u.id,
           COALESCE((
               SELECT h.new_status FROM history h
               WHERE h.user_id = u.id AND h.changed_at < b.day_end
               ORDER BY h.changed_at DESC, h.id DESC
               LIMIT 1
           ), u.status) AS status
    FROM bounds b CROSS JOIN scoped_users u
    WHERE u.created_at < b.day_end
      AND (u.deleted_at IS NULL OR u.deleted_at > b.day_start)
), statuses AS (
    SELECT unnest(ARRAY['active', 'suspended', 'dormant']::user_status[]) AS status
)
SELECT b.local_day, b.day_start, s.status::text AS status,
       count(d.id)::bigint AS count
FROM bounds b
CROSS JOIN statuses s
LEFT JOIN daily d ON d.local_day = b.local_day AND d.status = s.status
GROUP BY b.local_day, b.day_start, s.status
ORDER BY b.local_day, s.status
"#;

/// `GET /insights/daus`.
///
/// Count-style by design: `count(DISTINCT a.user_id)` skips the 0054 NULL
/// end users, so an unknown end user never registers as an additional
/// daily user and unknown-only activity keeps a day at zero. The window,
/// day boundaries, and `tz_offset` handling are attribution-independent.
pub async fn daus(
    State(state): State<AppState>,
    auth: AuthContext,
    authz: Authorizer,
    Query(query): Query<DauQuery>,
) -> ApiResult<Json<DausResponse>> {
    auth.require_scope("read")?;
    authz.require(Action::Read, &Resource::new(DEPLOYMENT_CONFIG_RESOURCE))?;
    let organization_id = parse_organization(query.organization_id.as_deref())?;
    require_organization(&authz, organization_id)?;
    let pool = pool(&state)?;
    let tz_offset = parse_offset(query.tz_offset)?;
    let (start, end) = parse_optional_window(
        query.start_time.as_deref(),
        query.end_time.as_deref(),
        DAU_DEFAULT_DAYS,
    )?;
    let template_ids: Vec<Uuid> = Vec::new();
    let sql = format!(
        r#"{ACTIVITY_CTE}, days AS (
        SELECT generate_series(
            date_trunc('day', p.start + make_interval(hours => $5)),
            date_trunc('day', p.end + make_interval(hours => $5)) - interval '1 microsecond',
            interval '1 day'
        ) AS local_day FROM params p
    ), bounds AS (
        SELECT d.local_day,
               timezone('UTC', d.local_day - make_interval(hours => $5)) AS day_start,
               timezone('UTC', d.local_day + interval '1 day' - make_interval(hours => $5)) AS day_end
        FROM days d
    )
    SELECT to_char(b.local_day, 'YYYY-MM-DD') AS date,
           count(DISTINCT a.user_id) AS amount
    FROM bounds b
    LEFT JOIN activity a ON a.started_at >= b.day_start AND a.started_at < b.day_end
    GROUP BY b.local_day, b.day_start ORDER BY b.local_day"#
    );
    let rows = sqlx::query(sqlx::AssertSqlSafe(sql))
        .bind(start)
        .bind(end)
        .bind(template_ids)
        .bind(organization_id)
        .bind(tz_offset)
        .fetch_all(pool)
        .await
        .map_err(|error| internal("deployment DAUs", &error))?;
    let entries = rows
        .into_iter()
        .map(|row| {
            Ok(DauEntry {
                date: row
                    .try_get("date")
                    .map_err(|error| internal("deployment DAUs", &error))?,
                amount: row
                    .try_get("amount")
                    .map_err(|error| internal("deployment DAUs", &error))?,
            })
        })
        .collect::<Result<Vec<_>, ApiError>>()?;
    Ok(Json(DausResponse {
        entries,
        tz_hour_offset: tz_offset,
    }))
}

/// `GET /insights/user-activity`.
pub async fn user_activity(
    State(state): State<AppState>,
    auth: AuthContext,
    authz: Authorizer,
    Query(query): Query<ReportQuery>,
) -> ApiResult<Json<UserActivityResponse>> {
    auth.require_scope("read")?;
    let (start, end) = parse_window(query.start_time.as_deref(), query.end_time.as_deref())?;
    let requested_template_ids = parse_template_ids(query.template_ids.as_deref())?;
    let organization_id = parse_organization(query.organization_id.as_deref())?;
    require_organization(&authz, organization_id)?;
    let pool = pool(&state)?;
    let template_scope =
        require_template_access(pool, &authz, organization_id, &requested_template_ids).await?;
    if matches!(&template_scope, Some(ids) if ids.is_empty()) {
        return Ok(Json(UserActivityResponse {
            report: UserActivityReport {
                start_time: start,
                end_time: end,
                template_ids: requested_template_ids,
                users: Vec::new(),
            },
        }));
    }
    let template_ids = match template_scope {
        Some(ids) => ids,
        None => requested_template_ids.clone(),
    };
    // NULL-tolerant grouping: `LEFT JOIN users` keeps the 0054 unknown
    // bucket (`user_id IS NULL`) as its own row with null
    // `username`/`avatar_url`, while named groups stay byte-identical.
    // Callers without an audit-scope grant get exactly the pre-0054 row
    // set: `u.id IS NOT NULL` reproduces the old inner join (unknown rows
    // and attributed rows whose user row is gone), so their named rows and
    // the report's observed templates are unchanged.
    let attribution_filter = if unknown_users_visible(&authz, organization_id) {
        ""
    } else {
        "WHERE u.id IS NOT NULL"
    };
    let sql = format!(
        r#"{ACTIVITY_CTE}
    SELECT a.user_id, u.username, u.avatar_url,
           array_remove(array_agg(DISTINCT a.template_id), NULL)::uuid[] AS template_ids,
           COALESCE(sum(a.seconds), 0)::bigint AS seconds
    FROM activity a LEFT JOIN users u ON u.id = a.user_id
    {attribution_filter}
    GROUP BY a.user_id, u.username, u.avatar_url
    ORDER BY a.user_id NULLS LAST"#
    );
    let rows = sqlx::query(sqlx::AssertSqlSafe(sql))
        .bind(start)
        .bind(end)
        .bind(template_ids.clone())
        .bind(organization_id)
        .fetch_all(pool)
        .await
        .map_err(|error| internal("user activity insights", &error))?;
    let mut observed = BTreeSet::new();
    let mut users = Vec::new();
    for row in rows {
        let ids = uuid_array(&row, "template_ids")?;
        observed.extend(ids.iter().copied());
        users.push(UserActivity {
            template_ids: ids,
            user_id: row
                .try_get("user_id")
                .map_err(|error| internal("user activity insights", &error))?,
            username: row
                .try_get("username")
                .map_err(|error| internal("user activity insights", &error))?,
            avatar_url: row
                .try_get("avatar_url")
                .map_err(|error| internal("user activity insights", &error))?,
            seconds: row
                .try_get("seconds")
                .map_err(|error| internal("user activity insights", &error))?,
        });
    }
    Ok(Json(UserActivityResponse {
        report: UserActivityReport {
            start_time: start,
            end_time: end,
            template_ids: report_template_ids(&requested_template_ids, observed),
            users,
        },
    }))
}

/// `GET /insights/user-latency`.
pub async fn user_latency(
    State(state): State<AppState>,
    auth: AuthContext,
    authz: Authorizer,
    Query(query): Query<ReportQuery>,
) -> ApiResult<Json<UserLatencyResponse>> {
    auth.require_scope("read")?;
    let (start, end) = parse_window(query.start_time.as_deref(), query.end_time.as_deref())?;
    let requested_template_ids = parse_template_ids(query.template_ids.as_deref())?;
    let organization_id = parse_organization(query.organization_id.as_deref())?;
    require_organization(&authz, organization_id)?;
    let pool = pool(&state)?;
    let template_scope =
        require_template_access(pool, &authz, organization_id, &requested_template_ids).await?;
    if matches!(&template_scope, Some(ids) if ids.is_empty()) {
        return Ok(Json(UserLatencyResponse {
            report: UserLatencyReport {
                start_time: start,
                end_time: end,
                template_ids: requested_template_ids,
                users: Vec::new(),
            },
        }));
    }
    let template_ids = match template_scope {
        Some(ids) => ids,
        None => requested_template_ids.clone(),
    };
    // Same NULL-tolerant grouping posture as `user_activity`: unknown
    // samples keep their own bucket (auditor-visible), named groups stay
    // byte-identical, and callers without an audit-scope grant get exactly
    // the pre-0054 inner-join row set. `agent_stats.user_id` is NOT NULL
    // with owner semantics today (out of the 0054 scope), so the unknown
    // bucket is empty in practice — the shape is honest-by-construction,
    // not a guess.
    let attribution_filter = if unknown_users_visible(&authz, organization_id) {
        ""
    } else {
        "WHERE u.id IS NOT NULL"
    };
    let sql = format!(
        r#"{LATENCY_CTE}
    SELECT l.user_id, u.username, u.avatar_url,
           array_agg(DISTINCT l.template_id)::uuid[] AS template_ids,
           COALESCE(PERCENTILE_CONT(0.5) WITHIN GROUP (ORDER BY l.latency_ms), -1)::float8 AS p50,
           COALESCE(PERCENTILE_CONT(0.95) WITHIN GROUP (ORDER BY l.latency_ms), -1)::float8 AS p95
    FROM latency l LEFT JOIN users u ON u.id = l.user_id
    {attribution_filter}
    GROUP BY l.user_id, u.username, u.avatar_url
    ORDER BY l.user_id NULLS LAST"#
    );
    let rows = sqlx::query(sqlx::AssertSqlSafe(sql))
        .bind(start)
        .bind(end)
        .bind(template_ids.clone())
        .bind(organization_id)
        .fetch_all(pool)
        .await
        .map_err(|error| internal("user latency insights", &error))?;
    let mut observed = BTreeSet::new();
    let mut users = Vec::new();
    for row in rows {
        let ids = uuid_array(&row, "template_ids")?;
        observed.extend(ids.iter().copied());
        users.push(UserLatency {
            template_ids: ids,
            user_id: row
                .try_get("user_id")
                .map_err(|error| internal("user latency insights", &error))?,
            username: row
                .try_get("username")
                .map_err(|error| internal("user latency insights", &error))?,
            avatar_url: row
                .try_get("avatar_url")
                .map_err(|error| internal("user latency insights", &error))?,
            latency_ms: ConnectionLatency {
                p50: row
                    .try_get("p50")
                    .map_err(|error| internal("user latency insights", &error))?,
                p95: row
                    .try_get("p95")
                    .map_err(|error| internal("user latency insights", &error))?,
            },
        });
    }
    Ok(Json(UserLatencyResponse {
        report: UserLatencyReport {
            start_time: start,
            end_time: end,
            template_ids: report_template_ids(&requested_template_ids, observed),
            users,
        },
    }))
}

/// `GET /insights/templates`.
pub async fn templates(
    State(state): State<AppState>,
    auth: AuthContext,
    authz: Authorizer,
    Query(query): Query<TemplateQuery>,
) -> ApiResult<Json<TemplateInsightsResponse>> {
    auth.require_scope("read")?;
    let (start, end) = parse_window(query.start_time.as_deref(), query.end_time.as_deref())?;
    let requested_template_ids = parse_template_ids(query.template_ids.as_deref())?;
    let organization_id = parse_organization(query.organization_id.as_deref())?;
    require_organization(&authz, organization_id)?;
    let pool = pool(&state)?;
    let template_scope =
        require_template_access(pool, &authz, organization_id, &requested_template_ids).await?;
    let (report_requested, interval_requested) = parse_sections(query.sections.as_deref())?;
    let (interval_days, interval_name) = parse_interval(query.interval.as_deref())?;
    if matches!(&template_scope, Some(ids) if ids.is_empty()) {
        let report = report_requested.then(|| TemplateInsightsReport {
            start_time: start,
            end_time: end,
            template_ids: requested_template_ids.clone(),
            active_users: 0,
            usage_total_seconds: 0,
            apps_usage: Vec::new(),
            parameters_usage: Vec::new(),
        });
        let interval_reports = if interval_requested {
            empty_interval_reports(
                start,
                end,
                interval_days,
                interval_name,
                &requested_template_ids,
            )
        } else {
            Vec::new()
        };
        return Ok(Json(TemplateInsightsResponse {
            report,
            interval_reports,
        }));
    }
    let template_ids = match template_scope {
        Some(ids) => ids,
        None => requested_template_ids.clone(),
    };
    let mut response = TemplateInsightsResponse::default();

    if report_requested {
        // `active_users` counts distinct *named* users (0054 NULL end
        // users are skipped, same posture as DAUs); `usage_total_seconds`
        // sums every recorded session including the unknown bucket, so an
        // auditor's per-user rows sum to exactly this total.
        let summary_sql = format!(
            r#"{ACTIVITY_CTE}
        SELECT count(DISTINCT user_id) AS active_users,
               COALESCE(sum(seconds), 0)::bigint AS usage_total_seconds,
               array_remove(array_agg(DISTINCT template_id), NULL)::uuid[] AS template_ids
        FROM activity"#
        );
        let summary = sqlx::query(sqlx::AssertSqlSafe(summary_sql))
            .bind(start)
            .bind(end)
            .bind(template_ids.clone())
            .bind(organization_id)
            .fetch_one(pool)
            .await
            .map_err(|error| internal("template insights summary", &error))?;
        let active_users = summary
            .try_get("active_users")
            .map_err(|error| internal("template insights summary", &error))?;
        let usage_total_seconds = summary
            .try_get("usage_total_seconds")
            .map_err(|error| internal("template insights summary", &error))?;
        let observed_ids = uuid_array(&summary, "template_ids")?;

        let apps_sql = format!(
            r#"{APP_ACTIVITY_CTE}
        SELECT method, slug,
               array_remove(array_agg(DISTINCT template_id), NULL)::uuid[] AS template_ids,
               sum(seconds)::bigint AS seconds, count(*)::bigint AS times_used
        FROM app_activity GROUP BY method, slug ORDER BY seconds DESC, method, slug"#
        );
        let app_rows = sqlx::query(sqlx::AssertSqlSafe(apps_sql))
            .bind(start)
            .bind(end)
            .bind(template_ids.clone())
            .bind(organization_id)
            .fetch_all(pool)
            .await
            .map_err(|error| internal("template app insights", &error))?;
        let mut apps_usage = Vec::new();
        for row in app_rows {
            let slug: String = row
                .try_get("slug")
                .map_err(|error| internal("template app insights", &error))?;
            let method: String = row
                .try_get("method")
                .map_err(|error| internal("template app insights", &error))?;
            apps_usage.push(TemplateAppUsage {
                template_ids: uuid_array(&row, "template_ids")?,
                display_name: if slug.is_empty() {
                    method.clone()
                } else {
                    slug.clone()
                },
                method,
                slug,
                icon: String::new(),
                seconds: row
                    .try_get("seconds")
                    .map_err(|error| internal("template app insights", &error))?,
                times_used: row
                    .try_get("times_used")
                    .map_err(|error| internal("template app insights", &error))?,
                seconds_is_upper_bound: false,
            });
        }

        let parameters_sql = format!(
            r#"{PARAMETER_CTE}
        SELECT template_id, name,
               COALESCE(NULLIF(display_name, ''), name) AS display_name,
               COALESCE(schema ->> 'type', 'string') AS parameter_type,
               COALESCE(schema ->> 'description', '') AS description,
               CASE WHEN jsonb_typeof(COALESCE(schema -> 'options', schema -> 'x-libredev' -> 'options')) = 'array'
                    THEN COALESCE(schema -> 'options', schema -> 'x-libredev' -> 'options')
                    ELSE '[]'::jsonb END AS options,
               value, count(*)::bigint AS count
        FROM parameter_usage
        GROUP BY template_id, name, display_name, schema, value
        ORDER BY template_id, name, value"#
        );
        let parameter_rows = sqlx::query(sqlx::AssertSqlSafe(parameters_sql))
            .bind(start)
            .bind(end)
            .bind(template_ids.clone())
            .bind(organization_id)
            .fetch_all(pool)
            .await
            .map_err(|error| internal("template parameter insights", &error))?;
        let mut parameters: BTreeMap<(Uuid, String), TemplateParameterUsage> = BTreeMap::new();
        for row in parameter_rows {
            let template_id = row
                .try_get::<Uuid, _>("template_id")
                .map_err(|error| internal("template parameter insights", &error))?;
            let name: String = row
                .try_get("name")
                .map_err(|error| internal("template parameter insights", &error))?;
            let options = row
                .try_get::<Value, _>("options")
                .map_err(|error| internal("template parameter insights", &error))?;
            let entry = parameters
                .entry((template_id, name.clone()))
                .or_insert_with(|| TemplateParameterUsage {
                    template_ids: vec![template_id],
                    display_name: row.try_get("display_name").unwrap_or_else(|_| name.clone()),
                    name,
                    parameter_type: row
                        .try_get("parameter_type")
                        .unwrap_or_else(|_| "string".to_owned()),
                    description: row.try_get("description").unwrap_or_default(),
                    options: options.as_array().cloned().unwrap_or_default(),
                    values: Vec::new(),
                });
            entry.values.push(TemplateParameterValue {
                value: row
                    .try_get("value")
                    .map_err(|error| internal("template parameter insights", &error))?,
                count: row
                    .try_get("count")
                    .map_err(|error| internal("template parameter insights", &error))?,
            });
        }

        response.report = Some(TemplateInsightsReport {
            start_time: start,
            end_time: end,
            template_ids: report_template_ids(
                &requested_template_ids,
                observed_ids.into_iter().collect(),
            ),
            active_users,
            usage_total_seconds,
            apps_usage,
            parameters_usage: parameters.into_values().collect(),
        });
    }

    if interval_requested {
        let interval_sql = format!(
            r#"{ACTIVITY_CTE}, series AS (
            SELECT generate_series(p.start, p.end - interval '1 microsecond',
                   make_interval(days => $5)) AS from_ FROM params p
        ), intervals AS (
            SELECT s.from_, LEAST(s.from_ + make_interval(days => $5), p.end) AS to_
            FROM series s CROSS JOIN params p
        )
        SELECT i.from_ AS start_time, i.to_ AS end_time,
               array_remove(array_agg(DISTINCT a.template_id), NULL)::uuid[] AS template_ids,
               count(DISTINCT a.user_id) AS active_users
        FROM intervals i
        LEFT JOIN activity a ON a.started_at >= i.from_ AND a.started_at < i.to_
        GROUP BY i.from_, i.to_ ORDER BY i.from_"#
        );
        let rows = sqlx::query(sqlx::AssertSqlSafe(interval_sql))
            .bind(start)
            .bind(end)
            .bind(template_ids.clone())
            .bind(organization_id)
            .bind(interval_days)
            .fetch_all(pool)
            .await
            .map_err(|error| internal("template interval insights", &error))?;
        for row in rows {
            response
                .interval_reports
                .push(TemplateInsightsIntervalReport {
                    start_time: row
                        .try_get("start_time")
                        .map_err(|error| internal("template interval insights", &error))?,
                    end_time: row
                        .try_get("end_time")
                        .map_err(|error| internal("template interval insights", &error))?,
                    template_ids: uuid_array(&row, "template_ids")?,
                    interval: interval_name.to_owned(),
                    active_users: row
                        .try_get("active_users")
                        .map_err(|error| internal("template interval insights", &error))?,
                });
        }
    }

    Ok(Json(response))
}

/// `GET /insights/user-status-counts`.
pub async fn user_status_counts(
    State(state): State<AppState>,
    auth: AuthContext,
    authz: Authorizer,
    Query(query): Query<UserStatusQuery>,
) -> ApiResult<Json<UserStatusCountsResponse>> {
    auth.require_scope("read")?;
    let organization_id = parse_organization(query.organization_id.as_deref())?;
    require_organization(&authz, organization_id)?;
    let user_resource = match organization_id {
        Some(organization) => Resource::new(resources::USER).in_org(organization),
        None => Resource::new(resources::USER),
    };
    authz.require(Action::Read, &user_resource)?;
    let pool = pool(&state)?;
    let timezone = query
        .timezone
        .as_deref()
        .map(str::trim)
        .filter(|timezone| !timezone.is_empty())
        .unwrap_or("UTC");
    let offset = parse_offset(query.tz_offset)?;
    if query.timezone.is_some() && offset != 0 {
        return Err(validation(
            "tz_offset",
            "tz_offset cannot be combined with timezone",
        ));
    }
    validate_timezone(pool, timezone).await?;
    let (start, end) = parse_optional_window(
        query.start_time.as_deref(),
        query.end_time.as_deref(),
        STATUS_DEFAULT_DAYS,
    )?;
    let rows = sqlx::query(USER_STATUS_SQL)
        .bind(start)
        .bind(end)
        .bind(timezone)
        .bind(offset)
        .bind(organization_id)
        .fetch_all(pool)
        .await
        .map_err(|error| internal("user status insights", &error))?;
    let mut status_counts: BTreeMap<String, Vec<UserStatusChangeCount>> = BTreeMap::new();
    for row in rows {
        let status: String = row
            .try_get("status")
            .map_err(|error| internal("user status insights", &error))?;
        status_counts
            .entry(status)
            .or_default()
            .push(UserStatusChangeCount {
                date: row
                    .try_get("day_start")
                    .map_err(|error| internal("user status insights", &error))?,
                count: row
                    .try_get("count")
                    .map_err(|error| internal("user status insights", &error))?,
            });
    }
    Ok(Json(UserStatusCountsResponse { status_counts }))
}
