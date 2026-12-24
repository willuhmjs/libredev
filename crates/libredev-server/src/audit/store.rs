//! Audit persistence with atomic transaction writes and keyset search.

use std::collections::BTreeSet;

use async_trait::async_trait;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use serde_json::{Value, json};
use sqlx::{PgConnection, PgPool, Postgres, QueryBuilder, Row as _};
use uuid::Uuid;

use super::{
    AuditRetentionConfig,
    event::{
        AuditAction, AuditEvent, AuditOrganizationRef, AuditResourceType, AuditStatus, AuditUser,
    },
};

/// Default maximum number of entries counted for one search.
pub const AUDIT_COUNT_CAP: usize = 2000;
/// Maximum number of entries in one page.
pub const MAX_PAGE_SIZE: usize = 255;
/// Default number of entries in one page.
pub const DEFAULT_PAGE_SIZE: usize = 50;

/// Storage-side failures.
#[derive(Debug, thiserror::Error)]
pub enum AuditError {
    #[error("audit store failure: {0}")]
    Store(String),
    #[error("audit store does not support same-transaction writes")]
    NotTransactional,
}

impl From<sqlx::Error> for AuditError {
    fn from(source: sqlx::Error) -> Self {
        Self::Store(source.to_string())
    }
}

/// Decoded `(time, id)` keyset cursor, newest first.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuditCursor {
    pub time: DateTime<Utc>,
    pub id: Uuid,
}

impl AuditCursor {
    /// Encode sign-flipped microseconds and a simple-form UUID.
    #[must_use]
    pub fn encode(self) -> String {
        let bits = self.time.timestamp_micros().cast_unsigned() ^ (1 << 63);
        format!("{bits:016x}{}", self.id.simple())
    }

    /// Decode a cursor produced by [`Self::encode`].
    #[must_use]
    pub fn decode(token: &str) -> Option<Self> {
        if token.len() != 48 || !token.is_ascii() {
            return None;
        }
        let bits = u64::from_str_radix(&token[..16], 16).ok()?;
        let time = DateTime::from_timestamp_micros((bits ^ (1 << 63)).cast_signed())?;
        let id = Uuid::parse_str(&token[16..]).ok()?;
        Some(Self { time, id })
    }
}

/// Normalized search filters.
#[derive(Debug, Clone)]
pub struct AuditFilters {
    pub cursor: Option<AuditCursor>,
    pub limit: usize,
    pub count_cap: usize,
    pub actor: Option<Uuid>,
    pub organization_id: Option<Uuid>,
    pub organization: Option<String>,
    /// Organization restriction enforced by the store. `None` is site-wide.
    pub organization_scope: Option<BTreeSet<Uuid>>,
    pub resource_type: Option<AuditResourceType>,
    pub resource_id: Option<String>,
    pub resource_target: Option<String>,
    pub action: Option<AuditAction>,
    pub username: Option<String>,
    pub email: Option<String>,
    pub after: Option<DateTime<Utc>>,
    pub before: Option<DateTime<Utc>>,
    pub build_reason: Option<String>,
    pub request_id: Option<String>,
}

impl Default for AuditFilters {
    fn default() -> Self {
        Self {
            cursor: None,
            limit: DEFAULT_PAGE_SIZE,
            count_cap: AUDIT_COUNT_CAP,
            actor: None,
            organization_id: None,
            organization: None,
            organization_scope: None,
            resource_type: None,
            resource_id: None,
            resource_target: None,
            action: None,
            username: None,
            email: None,
            after: None,
            before: None,
            build_reason: None,
            request_id: None,
        }
    }
}

/// One search page and its capped total before cursor pagination.
#[derive(Debug, Clone)]
pub struct AuditPage {
    pub audits: Vec<AuditEvent>,
    pub next_cursor: Option<AuditCursor>,
    pub total: usize,
}

/// Number of rows removed by one bounded retention pass.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AuditPurgeReport {
    pub audit_logs: u64,
    pub connection_logs: u64,
}

/// Every live organization id, for the auditor-scope enumeration in the
/// search handler (the per-organization `audit_log/read` decisions run in
/// memory over this list). Organization counts are tiny; no pagination.
///
/// # Errors
///
/// Returns the database failure.
pub async fn organization_ids(db: &PgPool) -> Result<Vec<Uuid>, AuditError> {
    let rows = sqlx::query("SELECT id FROM organizations WHERE deleted_at IS NULL")
        .fetch_all(db)
        .await?;
    Ok(rows.iter().map(|row| row.get("id")).collect())
}

/// Audit persistence port.
#[async_trait]
pub trait AuditStore: Send + Sync {
    /// Persist one standalone event.
    ///
    /// # Errors
    ///
    /// Returns a store failure.
    async fn record(&self, event: &AuditEvent) -> Result<(), AuditError>;

    /// Persist on the caller's transaction connection. The default rejects
    /// stores that cannot provide atomic rollback semantics.
    ///
    /// # Errors
    ///
    /// Returns [`AuditError::NotTransactional`] or the transaction's SQL error.
    async fn record_tx(
        &self,
        _conn: &mut PgConnection,
        _event: &AuditEvent,
    ) -> Result<(), AuditError> {
        Err(AuditError::NotTransactional)
    }

    /// Query with filters and keyset pagination, newest first.
    ///
    /// # Errors
    ///
    /// Returns a store failure.
    async fn search(&self, filters: &AuditFilters) -> Result<AuditPage, AuditError>;
}

fn sort_events(events: &mut [AuditEvent]) {
    events.sort_by(|left, right| {
        right
            .time
            .cmp(&left.time)
            .then_with(|| right.id.cmp(&left.id))
    });
}

/// Process-lifetime store for tests and embedded use.
#[derive(Debug, Default)]
pub struct InMemoryStore {
    events: std::sync::Mutex<Vec<AuditEvent>>,
}

impl InMemoryStore {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Snapshot of all events, newest first.
    #[must_use]
    pub fn events(&self) -> Vec<AuditEvent> {
        let mut events = self
            .events
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        sort_events(&mut events);
        events
    }
}

fn build_reason(event: &AuditEvent) -> Option<&str> {
    event
        .additional_fields
        .get("build_reason")
        .and_then(Value::as_str)
        .or_else(|| {
            event
                .additional_fields
                .get("build")
                .and_then(|build| build.get("build_reason"))
                .and_then(Value::as_str)
                .or_else(|| {
                    event
                        .additional_fields
                        .get("build")
                        .and_then(|build| build.get("reason"))
                        .and_then(Value::as_str)
                })
        })
}

fn matches(event: &AuditEvent, filters: &AuditFilters, include_cursor: bool) -> bool {
    if filters
        .actor
        .is_some_and(|actor| Some(actor) != event.user_id)
    {
        return false;
    }
    if filters
        .organization_id
        .is_some_and(|organization| Some(organization) != event.organization_id)
    {
        return false;
    }
    if let Some(scope) = &filters.organization_scope
        && !event
            .organization_id
            .is_some_and(|organization| scope.contains(&organization))
    {
        return false;
    }
    if filters.organization.as_deref().is_some_and(|expected| {
        !event
            .organization
            .as_ref()
            .is_some_and(|organization| organization.name.eq_ignore_ascii_case(expected))
    }) {
        return false;
    }
    if filters
        .resource_type
        .as_ref()
        .is_some_and(|resource| resource != &event.resource_type)
    {
        return false;
    }
    if filters
        .resource_id
        .as_deref()
        .is_some_and(|resource_id| resource_id != event.resource_id)
    {
        return false;
    }
    if filters
        .resource_target
        .as_deref()
        .is_some_and(|target| target != event.resource_target)
    {
        return false;
    }
    if filters.action.is_some_and(|action| action != event.action) {
        return false;
    }
    if filters.username.as_deref().is_some_and(|expected| {
        !event
            .user
            .as_ref()
            .is_some_and(|user| user.username.eq_ignore_ascii_case(expected))
    }) {
        return false;
    }
    if filters.email.as_deref().is_some_and(|expected| {
        !event
            .user
            .as_ref()
            .is_some_and(|user| user.email.eq_ignore_ascii_case(expected))
    }) {
        return false;
    }
    if filters.after.is_some_and(|time| event.time < time)
        || filters.before.is_some_and(|time| event.time > time)
    {
        return false;
    }
    if filters
        .build_reason
        .as_deref()
        .is_some_and(|expected| build_reason(event) != Some(expected))
    {
        return false;
    }
    if filters
        .request_id
        .as_deref()
        .is_some_and(|request_id| request_id != event.request_id)
    {
        return false;
    }
    if include_cursor && let Some(cursor) = filters.cursor {
        let older = event.time < cursor.time
            || (event.time == cursor.time && event.id.as_u128() < cursor.id.as_u128());
        if !older {
            return false;
        }
    }
    true
}

#[async_trait]
impl AuditStore for InMemoryStore {
    async fn record(&self, event: &AuditEvent) -> Result<(), AuditError> {
        self.events
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(event.clone());
        Ok(())
    }

    /// Accept transaction-scoped writes by appending immediately.
    ///
    /// The in-memory store cannot observe the caller's Postgres transaction,
    /// so a rollback after this call leaves the event appended — the accepted
    /// trade-off for test and embedded assemblies that attach this store to
    /// a database-backed router (crash-window guarantees are a property of
    /// [`SqlAuditStore`], which writes on the caller's connection). Recording
    /// through the transaction instead of rejecting it keeps mutating
    /// endpoints available in those assemblies; stores that genuinely cannot
    /// accept transactional writes keep the trait's deliberate
    /// [`AuditError::NotTransactional`] default.
    async fn record_tx(
        &self,
        _conn: &mut PgConnection,
        event: &AuditEvent,
    ) -> Result<(), AuditError> {
        self.events
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(event.clone());
        Ok(())
    }

    async fn search(&self, filters: &AuditFilters) -> Result<AuditPage, AuditError> {
        let all = self.events();
        let count_cap = filters.count_cap.clamp(1, AUDIT_COUNT_CAP);
        let total = all
            .iter()
            .filter(|event| matches(event, filters, false))
            .take(count_cap)
            .count();
        let limit = filters.limit.clamp(1, MAX_PAGE_SIZE);
        let mut audits = Vec::with_capacity(limit + 1);
        for event in all {
            if matches(&event, filters, true) {
                audits.push(event);
                if audits.len() > limit {
                    break;
                }
            }
        }
        let has_more = audits.len() > limit;
        audits.truncate(limit);
        let next_cursor = has_more.then(|| {
            let last = audits.last().expect("a truncated page is not empty");
            AuditCursor {
                time: last.time,
                id: last.id,
            }
        });
        Ok(AuditPage {
            audits,
            next_cursor,
            total,
        })
    }
}

/// Postgres store over `audit_logs`.
#[derive(Debug, Clone)]
pub struct SqlAuditStore {
    pool: PgPool,
}

// The baseline schema has non-null identity/IP columns and no status_code or
// resource_icon columns. Nil UUIDs and an unspecified IP represent missing
// values; a versioned additional_values envelope preserves the remaining wire
// fields. Reads also accept legacy, unwrapped additional_values objects.
const INSERT_SQL: &str = "INSERT INTO audit_logs (
    id, user_id, organization_id, ip, user_agent, request_id,
    resource_type, resource_id, resource_link, resource_target,
    action, diff, additional_values, is_agent, status, created_at
) VALUES (
    $1, $2, $3, $4::inet, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16
)";

const SELECT_COLUMNS: &str = "SELECT
    a.id, a.created_at, a.request_id, a.user_agent, host(a.ip) AS ip,
    a.user_id, a.organization_id, a.resource_type, a.resource_id,
    a.resource_link, a.resource_target, a.action, a.diff,
    a.additional_values, a.is_agent, a.status,
    u.username, u.email, u.name AS user_name, u.avatar_url,
    u.status::text AS user_status, u.deleted_at AS user_deleted_at,
    o.name AS organization_name, o.display_name AS organization_display_name,
    o.deleted_at AS organization_deleted_at
FROM audit_logs a
LEFT JOIN users u ON u.id = a.user_id
LEFT JOIN organizations o ON o.id = a.organization_id";

const COUNT_COLUMNS: &str = "SELECT count(*)
FROM audit_logs a
LEFT JOIN users u ON u.id = a.user_id
LEFT JOIN organizations o ON o.id = a.organization_id";

// Every delete selects a bounded, deterministic set of ids first. In
// particular, never replace these with an unbounded `DELETE ... WHERE
// created_at < ...`: a retention sweep must not stall the database on a large
// backlog.
const DELETE_OLD_AUDIT_LOGS_SQL: &str = "
    WITH old_logs AS (
        SELECT id
        FROM audit_logs
        WHERE created_at < $1
        ORDER BY created_at ASC, id ASC
        LIMIT $2
    )
    DELETE FROM audit_logs AS target
    USING old_logs
    WHERE target.id = old_logs.id";

const DELETE_OLD_CONNECTION_LOGS_SQL: &str = "
    WITH old_logs AS (
        SELECT id
        FROM connection_logs
        WHERE connect_time < $1
        ORDER BY connect_time ASC, id ASC
        LIMIT $2
    )
    DELETE FROM connection_logs AS target
    USING old_logs
    WHERE target.id = old_logs.id";

fn storage_metadata(event: &AuditEvent) -> Value {
    json!({
        "version": 1,
        "status_code": event.status_code,
        "resource_icon": event.resource_icon,
        "is_deleted": event.is_deleted,
        "is_agent": event.is_agent,
        "additional_fields": event.additional_fields,
    })
}

impl SqlAuditStore {
    #[must_use]
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Insert on the caller's open transaction connection.
    ///
    /// # Errors
    ///
    /// Returns serialization or SQL failures from the caller's transaction.
    pub async fn insert_tx(conn: &mut PgConnection, event: &AuditEvent) -> Result<(), sqlx::Error> {
        let diff = serde_json::to_value(&event.diff).map_err(|error| {
            sqlx::Error::Encode(Box::new(std::io::Error::other(error.to_string())))
        })?;
        let ip = if event.ip.is_empty() {
            "0.0.0.0"
        } else {
            event.ip.as_str()
        };
        sqlx::query(INSERT_SQL)
            .bind(event.id)
            .bind(event.user_id.unwrap_or(Uuid::nil()))
            .bind(event.organization_id.unwrap_or(Uuid::nil()))
            .bind(ip)
            .bind(&event.user_agent)
            .bind(&event.request_id)
            .bind(event.resource_type.as_str())
            .bind(&event.resource_id)
            .bind(&event.resource_link)
            .bind(&event.resource_target)
            .bind(event.action.as_str())
            .bind(diff)
            .bind(storage_metadata(event))
            .bind(event.is_agent)
            .bind(AuditStatus::from_status_code(event.status_code).as_str())
            .bind(event.time)
            .execute(&mut *conn)
            .await?;
        Ok(())
    }

    /// Purge one bounded batch for each enabled retention window.
    ///
    /// `now` is supplied explicitly so callers and tests can use the same
    /// cutoff for both log types. A zero duration is disabled and performs no
    /// statement for that log type. The batch limit applies independently to
    /// `audit_logs` and `connection_logs`.
    ///
    /// # Errors
    ///
    /// Returns an error for a non-positive batch limit, a retention duration
    /// outside chrono's range, or a database failure.
    pub async fn purge_expired(
        &self,
        now: DateTime<Utc>,
        retention: AuditRetentionConfig,
        batch_limit: i64,
    ) -> Result<AuditPurgeReport, AuditError> {
        let mut connection = self.pool.acquire().await?;
        Self::purge_expired_tx(&mut connection, now, retention, batch_limit).await
    }

    /// Purge on the caller's transaction, allowing the singleton election and
    /// both bounded deletes to commit or roll back together.
    ///
    /// # Errors
    ///
    /// Returns an error for a non-positive batch limit, a retention duration
    /// outside chrono's range, or a database failure.
    pub async fn purge_expired_tx(
        conn: &mut PgConnection,
        now: DateTime<Utc>,
        retention: AuditRetentionConfig,
        batch_limit: i64,
    ) -> Result<AuditPurgeReport, AuditError> {
        if batch_limit <= 0 {
            return Err(AuditError::Store(
                "audit retention batch limit must be positive".to_owned(),
            ));
        }
        let mut report = AuditPurgeReport::default();
        if !retention.audit_logs.is_zero() {
            let cutoff = retention_cutoff(now, retention.audit_logs)?;
            report.audit_logs = sqlx::query(DELETE_OLD_AUDIT_LOGS_SQL)
                .bind(cutoff)
                .bind(batch_limit)
                .execute(&mut *conn)
                .await?
                .rows_affected();
        }
        if !retention.connection_logs.is_zero() {
            let cutoff = retention_cutoff(now, retention.connection_logs)?;
            report.connection_logs = sqlx::query(DELETE_OLD_CONNECTION_LOGS_SQL)
                .bind(cutoff)
                .bind(batch_limit)
                .execute(&mut *conn)
                .await?
                .rows_affected();
        }
        Ok(report)
    }

    #[must_use]
    pub fn pool(&self) -> &PgPool {
        &self.pool
    }
}

fn retention_cutoff(
    now: DateTime<Utc>,
    retention: std::time::Duration,
) -> Result<DateTime<Utc>, AuditError> {
    let retention = ChronoDuration::from_std(retention)
        .map_err(|error| AuditError::Store(format!("retention duration is too large: {error}")))?;
    now.checked_sub_signed(retention).ok_or_else(|| {
        AuditError::Store("retention cutoff is outside the supported timestamp range".to_owned())
    })
}

#[async_trait]
impl AuditStore for SqlAuditStore {
    async fn record(&self, event: &AuditEvent) -> Result<(), AuditError> {
        let mut connection = self.pool.acquire().await?;
        Self::insert_tx(&mut connection, event).await?;
        Ok(())
    }

    async fn record_tx(
        &self,
        conn: &mut PgConnection,
        event: &AuditEvent,
    ) -> Result<(), AuditError> {
        Self::insert_tx(conn, event).await?;
        Ok(())
    }

    async fn search(&self, filters: &AuditFilters) -> Result<AuditPage, AuditError> {
        let mut count = QueryBuilder::<Postgres>::new(COUNT_COLUMNS);
        push_filters(&mut count, filters, false);
        let total = count
            .build_query_scalar::<i64>()
            .fetch_one(&self.pool)
            .await?;
        let total = usize::try_from(total.max(0)).unwrap_or(usize::MAX);
        let total = total.min(filters.count_cap.clamp(1, AUDIT_COUNT_CAP));

        let limit = i64::try_from(filters.limit.clamp(1, MAX_PAGE_SIZE))
            .unwrap_or(i64::try_from(MAX_PAGE_SIZE).unwrap_or(i64::MAX));
        let limit_usize = usize::try_from(limit).unwrap_or(MAX_PAGE_SIZE);
        let mut query = QueryBuilder::<Postgres>::new(SELECT_COLUMNS);
        push_filters(&mut query, filters, true);
        query
            .push(" ORDER BY a.created_at DESC, a.id DESC LIMIT ")
            .push_bind(limit + 1);
        let rows = query.build().fetch_all(&self.pool).await?;
        let has_more = i64::try_from(rows.len()).unwrap_or(i64::MAX) > limit;
        let mut audits = Vec::with_capacity(rows.len().min(limit_usize));
        for row in rows.into_iter().take(limit_usize) {
            audits.push(event_from_row(&row)?);
        }
        let next_cursor = has_more.then(|| {
            let last = audits.last().expect("a truncated page is not empty");
            AuditCursor {
                time: last.time,
                id: last.id,
            }
        });
        Ok(AuditPage {
            audits,
            next_cursor,
            total,
        })
    }
}

fn push_filters(query: &mut QueryBuilder<Postgres>, filters: &AuditFilters, include_cursor: bool) {
    query.push(" WHERE a.deleted_at IS NULL");
    if let Some(actor) = filters.actor {
        query.push(" AND a.user_id = ").push_bind(actor);
    }
    if let Some(organization) = filters.organization_id {
        query
            .push(" AND a.organization_id = ")
            .push_bind(organization);
    }
    if let Some(scope) = &filters.organization_scope {
        let organizations = scope.iter().copied().collect::<Vec<_>>();
        query
            .push(" AND a.organization_id = ANY(")
            .push_bind(organizations)
            .push(")");
    }
    if let Some(organization) = &filters.organization {
        query
            .push(" AND lower(o.name) = lower(")
            .push_bind(organization.clone())
            .push(")");
    }
    if let Some(resource_type) = &filters.resource_type {
        query
            .push(" AND a.resource_type = ")
            .push_bind(resource_type.as_str().to_owned());
    }
    if let Some(resource_id) = &filters.resource_id {
        query
            .push(" AND a.resource_id = ")
            .push_bind(resource_id.clone());
    }
    if let Some(resource_target) = &filters.resource_target {
        query
            .push(" AND a.resource_target = ")
            .push_bind(resource_target.clone());
    }
    if let Some(action) = filters.action {
        query.push(" AND a.action = ").push_bind(action.as_str());
    }
    if let Some(username) = &filters.username {
        query
            .push(" AND lower(u.username) = lower(")
            .push_bind(username.clone())
            .push(")");
    }
    if let Some(email) = &filters.email {
        query
            .push(" AND lower(u.email) = lower(")
            .push_bind(email.clone())
            .push(")");
    }
    if let Some(after) = filters.after {
        query.push(" AND a.created_at >= ").push_bind(after);
    }
    if let Some(before) = filters.before {
        query.push(" AND a.created_at <= ").push_bind(before);
    }
    if let Some(build_reason) = &filters.build_reason {
        query
            .push(" AND COALESCE(a.additional_values->'additional_fields'->>'build_reason', ")
            .push("a.additional_values->>'build_reason', ")
            .push("a.additional_values->'build'->>'build_reason', ")
            .push("a.additional_values->'build'->>'reason') = ")
            .push_bind(build_reason.clone());
    }
    if let Some(request_id) = &filters.request_id {
        query
            .push(" AND a.request_id = ")
            .push_bind(request_id.clone());
    }
    if include_cursor && let Some(cursor) = filters.cursor {
        query
            .push(" AND (a.created_at, a.id) < (")
            .push_bind(cursor.time)
            .push(", ")
            .push_bind(cursor.id)
            .push(")");
    }
}

struct StoredMetadata {
    additional_fields: Value,
    status_code: i32,
    resource_icon: String,
    is_agent: bool,
    is_deleted: bool,
}

fn metadata_from_row(row: &sqlx::postgres::PgRow) -> Result<StoredMetadata, AuditError> {
    let stored: Option<Value> = row.try_get("additional_values")?;
    let versioned = stored
        .as_ref()
        .filter(|value| value.get("version").and_then(Value::as_i64) == Some(1));
    let additional_fields = versioned
        .and_then(|value| value.get("additional_fields"))
        .cloned()
        .or_else(|| stored.clone())
        .unwrap_or_else(|| json!({}));
    let legacy_status: String = row.try_get("status")?;
    let legacy_status = legacy_status.parse().unwrap_or(AuditStatus::Unknown);
    let status_code = versioned
        .and_then(|value| value.get("status_code"))
        .and_then(Value::as_i64)
        .and_then(|value| i32::try_from(value).ok())
        .unwrap_or_else(|| legacy_status.legacy_status_code());
    let resource_icon = versioned
        .and_then(|value| value.get("resource_icon"))
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    let legacy_agent: bool = row.try_get("is_agent")?;
    let is_agent = versioned
        .and_then(|value| value.get("is_agent"))
        .and_then(Value::as_bool)
        .unwrap_or(legacy_agent);
    let is_deleted = versioned
        .and_then(|value| value.get("is_deleted"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    Ok(StoredMetadata {
        additional_fields,
        status_code,
        resource_icon,
        is_agent,
        is_deleted,
    })
}

fn user_from_row(
    row: &sqlx::postgres::PgRow,
    user_id: Option<Uuid>,
) -> Result<(Option<AuditUser>, bool), AuditError> {
    let username: Option<String> = row.try_get("username")?;
    let deleted = row
        .try_get::<Option<DateTime<Utc>>, _>("user_deleted_at")?
        .is_some();
    let user = match (user_id, username) {
        (Some(id), Some(username)) => Some(AuditUser {
            id,
            username,
            name: row
                .try_get::<Option<String>, _>("user_name")?
                .unwrap_or_default(),
            avatar_url: row
                .try_get::<Option<String>, _>("avatar_url")?
                .unwrap_or_default(),
            email: row
                .try_get::<Option<String>, _>("email")?
                .unwrap_or_default(),
            status: row
                .try_get::<Option<String>, _>("user_status")?
                .unwrap_or_default(),
        }),
        _ => None,
    };
    Ok((user, deleted))
}

fn organization_from_row(
    row: &sqlx::postgres::PgRow,
    organization_id: Option<Uuid>,
) -> Result<(Option<AuditOrganizationRef>, bool), AuditError> {
    let name: Option<String> = row.try_get("organization_name")?;
    let deleted = row
        .try_get::<Option<DateTime<Utc>>, _>("organization_deleted_at")?
        .is_some();
    let organization = match (organization_id, name) {
        (Some(id), Some(name)) => Some(AuditOrganizationRef {
            id,
            name,
            display_name: row
                .try_get::<Option<String>, _>("organization_display_name")?
                .unwrap_or_default(),
        }),
        _ => None,
    };
    Ok((organization, deleted))
}

fn event_from_row(row: &sqlx::postgres::PgRow) -> Result<AuditEvent, AuditError> {
    let raw_user_id: Uuid = row.try_get("user_id")?;
    let raw_organization_id: Uuid = row.try_get("organization_id")?;
    let user_id = (raw_user_id != Uuid::nil()).then_some(raw_user_id);
    let organization_id = (raw_organization_id != Uuid::nil()).then_some(raw_organization_id);
    let resource_type = AuditResourceType::from(row.try_get::<String, _>("resource_type")?);
    let resource_id: String = row.try_get("resource_id")?;
    let action = row
        .try_get::<String, _>("action")?
        .parse()
        .unwrap_or(AuditAction::Unknown);
    let diff = serde_json::from_value(row.try_get("diff")?)
        .map_err(|error: serde_json::Error| AuditError::Store(error.to_string()))?;
    let StoredMetadata {
        additional_fields,
        status_code,
        resource_icon,
        is_agent,
        is_deleted,
    } = metadata_from_row(row)?;
    let (user, user_deleted) = user_from_row(row, user_id)?;
    let (organization, organization_deleted) = organization_from_row(row, organization_id)?;
    let resource_uuid = Uuid::parse_str(&resource_id).ok();
    let is_deleted = is_deleted
        || match &resource_type {
            AuditResourceType::User => resource_uuid == user_id && user_deleted,
            AuditResourceType::Organization => {
                resource_uuid == organization_id && organization_deleted
            }
            _ => false,
        };
    let ip: String = row.try_get("ip")?;
    let ip = ip
        .parse::<std::net::IpAddr>()
        .ok()
        .filter(|address| !address.is_unspecified())
        .map_or_else(String::new, |address| address.to_string());
    let mut event = AuditEvent {
        id: row.try_get("id")?,
        request_id: row.try_get("request_id")?,
        time: row.try_get("created_at")?,
        ip,
        user_agent: row.try_get("user_agent")?,
        resource_type,
        resource_id,
        resource_target: row.try_get("resource_target")?,
        resource_icon,
        action,
        diff,
        status_code,
        additional_fields,
        description: String::new(),
        resource_link: row.try_get("resource_link")?,
        is_deleted,
        organization,
        user,
        user_id,
        organization_id,
        is_agent,
    };
    event.recompute_description();
    Ok(event)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cursor_round_trip_and_reject() {
        for micros in [1_700_000_000_123_456, -5_000_000_000] {
            let cursor = AuditCursor {
                time: DateTime::from_timestamp_micros(micros).expect("timestamp"),
                id: Uuid::now_v7(),
            };
            assert_eq!(AuditCursor::decode(&cursor.encode()), Some(cursor));
        }
        assert!(AuditCursor::decode("short").is_none());
        assert!(AuditCursor::decode(&"z".repeat(48)).is_none());
        let invalid = format!("{}{}", "0".repeat(16), "z".repeat(32));
        assert!(AuditCursor::decode(&invalid).is_none());
    }

    fn event(user: Uuid, organization: Uuid, day: i64) -> AuditEvent {
        AuditEvent::background(
            AuditAction::Create,
            super::super::event::AuditResource::new(
                AuditResourceType::Workspace,
                format!("resource-{day}"),
            )
            .with_target("demo")
            .in_organization(organization),
        )
        .with_time(DateTime::from_timestamp(1_700_000_000 + day * 86_400, 0).expect("timestamp"))
        .with_actor(AuditUser {
            id: user,
            username: format!("user-{user}"),
            name: String::new(),
            avatar_url: String::new(),
            email: format!("{user}@example.com"),
            status: "active".to_owned(),
        })
        .with_organization_ref(AuditOrganizationRef {
            id: organization,
            name: format!("org-{organization}"),
            display_name: String::new(),
        })
        .with_additional(json!({"build_reason": "initiator"}))
        .with_request_id(format!("request-{day}"))
    }

    #[tokio::test]
    async fn memory_search_applies_scope_filters_total_and_cursor() {
        let store = InMemoryStore::new();
        let alice = Uuid::new_v4();
        let bob = Uuid::new_v4();
        let org_a = Uuid::new_v4();
        let org_b = Uuid::new_v4();
        for (user, organization, day) in [(alice, org_a, 1), (bob, org_a, 2), (alice, org_b, 3)] {
            store
                .record(&event(user, organization, day))
                .await
                .expect("seed");
        }
        let page = store
            .search(&AuditFilters {
                organization_scope: Some(BTreeSet::from([org_a])),
                build_reason: Some("initiator".to_owned()),
                limit: 1,
                ..AuditFilters::default()
            })
            .await
            .expect("search");
        assert_eq!(page.total, 2);
        assert_eq!(page.audits.len(), 1);
        assert_eq!(page.audits[0].organization_id, Some(org_a));
        let cursor = page.next_cursor.expect("second page");
        let second = store
            .search(&AuditFilters {
                organization_scope: Some(BTreeSet::from([org_a])),
                cursor: Some(cursor),
                limit: 1,
                ..AuditFilters::default()
            })
            .await
            .expect("second page");
        assert_eq!(second.audits.len(), 1);
        assert!(second.next_cursor.is_none());
        assert_ne!(second.audits[0].id, page.audits[0].id);
    }
}
