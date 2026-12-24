//! Store projection over `connection_logs`.
//!
//! The table is written by other lanes (the agents lane's
//! `POST /agent/connections` reporter and the terminal lane's
//! `reconnecting_pty` writer); this module only reads it. Rows survive
//! workspace hard deletes by design (spec 01 OQ2 pattern), so every join
//! here is a LEFT JOIN and the view carries `Option`al names for
//! organization, workspace, owner, user, and agent.
//!
//! The projection owns two read-path duties the writers never had:
//!
//! - the RBAC predicate (`organization_id = ANY(audit_orgs) OR user_id =
//!   actor`, dropped entirely for site-wide auditors);
//! - redaction: `user_agent` and `disconnect_reason` are client- and
//!   agent-supplied free text whose writers do not sanitize, so URL
//!   credentials are stripped and oversized strings clipped at read time.

use chrono::{DateTime, Utc};
use serde::Serialize;
use sqlx::{PgPool, Postgres, QueryBuilder, Row as _};
use uuid::Uuid;

/// Default page size for connection-log reads.
pub const DEFAULT_PAGE_SIZE: usize = 50;
/// Hard page cap so one poll cannot drain the log into a response body.
pub const MAX_PAGE_SIZE: usize = 200;
/// Pre-cursor total cap (the reference connection-log count cap).
pub const CONNECTION_COUNT_CAP: usize = 2_000;
/// `user_agent` strings are client-supplied; clip oversized ones.
const MAX_USER_AGENT_BYTES: usize = 512;
/// Agent-reported disconnect reasons are free text; clip oversized ones.
const MAX_REASON_BYTES: usize = 512;
/// Reported client session ids are 32-hex in practice; clip generously.
const MAX_SESSION_ID_BYTES: usize = 128;
/// Cap for the agent-reported destination (app slugs and `host:port`
/// targets are short; the cap keeps hostile free text bounded).
const MAX_DESTINATION_BYTES: usize = 256;

/// Opaque keyset cursor over the `(connect_time DESC, id DESC)` order.
/// Encoded exactly like the audit lane's token: sign-flipped microseconds
/// as 16 hex digits followed by the simple-form UUID (48 ASCII chars).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConnectionCursor {
    pub time: DateTime<Utc>,
    pub id: Uuid,
}

impl ConnectionCursor {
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

/// Normalized read filters. The three scope fields come from the handler's
/// RBAC resolution, never from client input.
#[derive(Debug, Clone)]
pub struct ConnectionFilters {
    /// RBAC: the requesting actor; plain members see rows with this `user_id`.
    pub actor: Uuid,
    /// RBAC: true skips the scope predicate (site-wide audit read).
    pub site_wide: bool,
    /// RBAC: organizations where the actor holds `audit_log/read`.
    pub audit_orgs: Vec<Uuid>,
    /// Narrowing filters (validated at the boundary).
    pub organization_id: Option<Uuid>,
    pub user_id: Option<Uuid>,
    pub username: Option<String>,
    pub workspace_owner_id: Option<Uuid>,
    pub workspace_owner: Option<String>,
    pub workspace_id: Option<Uuid>,
    pub agent_id: Option<Uuid>,
    pub connection_id: Option<Uuid>,
    pub client_session_id: Option<String>,
    pub method: Option<&'static str>,
    pub ongoing: Option<bool>,
    pub connected_after: Option<DateTime<Utc>>,
    pub connected_before: Option<DateTime<Utc>>,
    pub cursor: Option<ConnectionCursor>,
    pub limit: usize,
    pub count_cap: usize,
}

impl Default for ConnectionFilters {
    fn default() -> Self {
        Self {
            actor: Uuid::nil(),
            site_wide: false,
            audit_orgs: Vec::new(),
            organization_id: None,
            user_id: None,
            username: None,
            workspace_owner_id: None,
            workspace_owner: None,
            workspace_id: None,
            agent_id: None,
            connection_id: None,
            client_session_id: None,
            method: None,
            ongoing: None,
            connected_after: None,
            connected_before: None,
            cursor: None,
            limit: DEFAULT_PAGE_SIZE,
            count_cap: CONNECTION_COUNT_CAP,
        }
    }
}

/// One cursor page with the spec-capped pre-cursor total.
#[derive(Debug, Clone, Serialize)]
pub struct ConnectionLogPage {
    pub items: Vec<ConnectionLogView>,
    pub next_cursor: Option<String>,
    pub total: usize,
    pub count_cap: usize,
}

/// One projected connection row. Names are `Option`al because rows
/// outlive the workspace and user rows they reference.
#[derive(Debug, Clone, Serialize)]
pub struct ConnectionLogView {
    pub id: Uuid,
    pub connect_time: DateTime<Utc>,
    pub disconnect_time: Option<DateTime<Utc>>,
    /// Agent-reported close reason, redacted of URL credentials.
    pub disconnect_reason: Option<String>,
    pub organization_id: Uuid,
    pub organization_name: Option<String>,
    pub workspace_id: Uuid,
    pub workspace_name: Option<String>,
    /// Username of the workspace's owner (the attribution the agent
    /// reporter carries; end-user rows carry it too as context).
    pub workspace_owner: Option<String>,
    pub agent_id: Option<Uuid>,
    pub agent_name: Option<String>,
    /// End user, resolved only from an authenticated server-side attach
    /// grant (0054). `None` is an *unknown* end user — the agent reporter
    /// carries no identity and never substitutes the workspace owner.
    /// Unknown rows stay invisible to owner-scoped reads (they are not the
    /// owner's rows); audit-scope holders see them with `username`/`email`
    /// null.
    pub user_id: Option<Uuid>,
    pub username: Option<String>,
    pub email: Option<String>,
    /// One of the table's CHECK vocabulary: `ssh`, `reconnecting_pty`,
    /// `workspace_app`, `port_forwarding`, `tunnel`.
    pub method: String,
    /// Agent-reported destination (app slug or `host:port` forward target).
    /// Redacted like other agent-supplied free text; audit content only,
    /// never an authorization input.
    pub destination: Option<String>,
    pub ip: Option<String>,
    /// Client-supplied; redacted of URL credentials and clipped.
    pub user_agent: Option<String>,
    /// Exit code (ssh/pty) or HTTP status (app/forward/tunnel).
    pub code: Option<i32>,
    pub rx_bytes: Option<i64>,
    pub tx_bytes: Option<i64>,
    pub client_session_id: Option<String>,
}

/// Every organization id, for the auditor-scope enumeration in the
/// handler. Organization counts are tiny; no pagination needed.
pub async fn organization_ids(db: &PgPool) -> Result<Vec<Uuid>, sqlx::Error> {
    let rows = sqlx::query("SELECT id FROM organizations WHERE deleted_at IS NULL")
        .fetch_all(db)
        .await?;
    Ok(rows.iter().map(|row| row.get("id")).collect())
}

/// Resolve an organization name (case-insensitive) to its id.
pub async fn organization_by_name(db: &PgPool, name: &str) -> Result<Option<Uuid>, sqlx::Error> {
    Ok(sqlx::query(
        "SELECT id FROM organizations WHERE lower(name) = lower($1) AND deleted_at IS NULL",
    )
    .bind(name)
    .fetch_optional(db)
    .await?
    .map(|row| row.get("id")))
}

/// Read one filtered page newest-first plus the capped pre-cursor total.
///
/// `limit + 1` rows are fetched to detect truncation; `next_cursor` is set
/// only when more rows match the filter than the page carried.
pub async fn read_page(
    db: &PgPool,
    filters: &ConnectionFilters,
) -> Result<ConnectionLogPage, sqlx::Error> {
    let limit = filters.limit.clamp(1, MAX_PAGE_SIZE);

    let mut count = QueryBuilder::<Postgres>::new(COUNT_PREFIX);
    push_filters(&mut count, filters, false);
    let count_cap = filters.count_cap.clamp(1, CONNECTION_COUNT_CAP);
    count
        .push(" LIMIT ")
        .push_bind(i64::try_from(count_cap).unwrap_or(i64::MAX));
    count.push(")");
    let raw_total = count.build_query_scalar::<i64>().fetch_one(db).await?;
    let raw_total = usize::try_from(raw_total.max(0)).unwrap_or(usize::MAX);
    let total = raw_total.min(count_cap);

    let mut query = QueryBuilder::<Postgres>::new(SELECT_COLUMNS);
    push_filters(&mut query, filters, true);
    query
        .push(" ORDER BY cl.connect_time DESC, cl.id DESC LIMIT ")
        .push_bind(i64::try_from(limit + 1).unwrap_or(i64::MAX));
    let rows = query.build().fetch_all(db).await?;
    let has_more = rows.len() > limit;
    let mut items = Vec::with_capacity(rows.len().min(limit));
    for row in rows.into_iter().take(limit) {
        items.push(view_from_row(&row));
    }
    let next_cursor = has_more.then(|| {
        let last = items.last().expect("a truncated page is not empty");
        ConnectionCursor {
            time: last.connect_time,
            id: last.id,
        }
        .encode()
    });
    Ok(ConnectionLogPage {
        items,
        next_cursor,
        total,
        count_cap,
    })
}

const SELECT_COLUMNS: &str = "SELECT cl.id, cl.organization_id, cl.workspace_id, cl.agent_id, \
       cl.user_id, cl.method, cl.destination, host(cl.ip) AS ip, cl.user_agent, cl.code, \
       cl.connect_time, cl.disconnect_time, cl.disconnect_reason, \
       cl.rx_bytes, cl.tx_bytes, cl.client_session_id, \
       o.name AS organization_name, \
       u.username, u.email, \
       w.name AS workspace_name, \
       wo.username AS workspace_owner_username, \
       a.name AS agent_name \
FROM connection_logs cl \
LEFT JOIN organizations o ON o.id = cl.organization_id \
LEFT JOIN users u ON u.id = cl.user_id \
LEFT JOIN workspaces w ON w.id = cl.workspace_id \
LEFT JOIN users wo ON wo.id = w.owner_id \
LEFT JOIN workspace_agents a ON a.id = cl.agent_id";

/// Count the same filter set with the cap applied inside the subquery, so
/// a huge log never pays for a full exact count.
const COUNT_PREFIX: &str = "SELECT COUNT(*) FROM (SELECT 1 FROM connection_logs cl \
LEFT JOIN organizations o ON o.id = cl.organization_id \
LEFT JOIN users u ON u.id = cl.user_id \
LEFT JOIN workspaces w ON w.id = cl.workspace_id \
LEFT JOIN users wo ON wo.id = w.owner_id \
LEFT JOIN workspace_agents a ON a.id = cl.agent_id";

fn push_filters(
    query: &mut QueryBuilder<Postgres>,
    filters: &ConnectionFilters,
    include_cursor: bool,
) {
    if filters.site_wide {
        query.push(" WHERE TRUE");
    } else {
        // Owner/auditor narrowing: auditors carry every organization where
        // they hold `audit_log/read`; everyone else sees rows attributed to
        // themselves. An empty auditor set is the plain-member posture.
        // Since 0054 `user_id` can be NULL (unknown end user): SQL NULL
        // never equals the actor, so unknown rows are deliberately outside
        // owner-scoped visibility — an owner cannot see an unattributed
        // row as their own. Audit scopes (organization membership of the
        // row) still see them with the user fields projected null.
        query
            .push(" WHERE (cl.organization_id = ANY(")
            .push_bind(filters.audit_orgs.clone())
            .push(") OR cl.user_id = ")
            .push_bind(filters.actor)
            .push(")");
    }
    if let Some(organization) = filters.organization_id {
        query
            .push(" AND cl.organization_id = ")
            .push_bind(organization);
    }
    if let Some(user) = filters.user_id {
        query.push(" AND cl.user_id = ").push_bind(user);
    }
    if let Some(username) = &filters.username {
        query
            .push(" AND lower(u.username) = lower(")
            .push_bind(username.clone())
            .push(")");
    }
    if let Some(owner) = filters.workspace_owner_id {
        query.push(" AND w.owner_id = ").push_bind(owner);
    }
    if let Some(owner) = &filters.workspace_owner {
        query
            .push(" AND lower(wo.username) = lower(")
            .push_bind(owner.clone())
            .push(")");
    }
    if let Some(workspace) = filters.workspace_id {
        query.push(" AND cl.workspace_id = ").push_bind(workspace);
    }
    if let Some(agent) = filters.agent_id {
        query.push(" AND cl.agent_id = ").push_bind(agent);
    }
    if let Some(connection) = filters.connection_id {
        query.push(" AND cl.id = ").push_bind(connection);
    }
    if let Some(session) = &filters.client_session_id {
        query
            .push(" AND cl.client_session_id = ")
            .push_bind(session.clone());
    }
    if let Some(method) = filters.method {
        query.push(" AND cl.method = ").push_bind(method);
    }
    match filters.ongoing {
        Some(true) => {
            query.push(" AND cl.disconnect_time IS NULL");
        }
        Some(false) => {
            query.push(" AND cl.disconnect_time IS NOT NULL");
        }
        None => {}
    }
    if let Some(after) = filters.connected_after {
        query.push(" AND cl.connect_time >= ").push_bind(after);
    }
    if let Some(before) = filters.connected_before {
        query.push(" AND cl.connect_time <= ").push_bind(before);
    }
    if include_cursor && let Some(cursor) = filters.cursor {
        // Row-value comparison matches the (connect_time DESC, id DESC)
        // ordering without an OR expansion.
        query
            .push(" AND (cl.connect_time, cl.id) < (")
            .push_bind(cursor.time)
            .push(", ")
            .push_bind(cursor.id)
            .push(")");
    }
}

fn view_from_row(row: &sqlx::postgres::PgRow) -> ConnectionLogView {
    let text = |column: &str| row.try_get::<Option<String>, _>(column).unwrap_or(None);
    ConnectionLogView {
        id: row.get("id"),
        connect_time: row.get("connect_time"),
        disconnect_time: row
            .try_get::<Option<DateTime<Utc>>, _>("disconnect_time")
            .unwrap_or(None),
        disconnect_reason: text("disconnect_reason")
            .map(|reason| sanitize_text(&reason, MAX_REASON_BYTES)),
        organization_id: row.get("organization_id"),
        organization_name: text("organization_name"),
        workspace_id: row.get("workspace_id"),
        workspace_name: text("workspace_name"),
        workspace_owner: text("workspace_owner_username"),
        agent_id: row.try_get::<Option<Uuid>, _>("agent_id").unwrap_or(None),
        agent_name: text("agent_name"),
        user_id: row.try_get::<Option<Uuid>, _>("user_id").unwrap_or(None),
        username: text("username"),
        email: text("email"),
        method: row.get("method"),
        destination: text("destination")
            .map(|destination| sanitize_text(&destination, MAX_DESTINATION_BYTES)),
        ip: text("ip"),
        user_agent: text("user_agent").map(|agent| sanitize_text(&agent, MAX_USER_AGENT_BYTES)),
        code: row.try_get::<Option<i32>, _>("code").unwrap_or(None),
        rx_bytes: row.try_get::<Option<i64>, _>("rx_bytes").unwrap_or(None),
        tx_bytes: row.try_get::<Option<i64>, _>("tx_bytes").unwrap_or(None),
        client_session_id: text("client_session_id")
            .map(|session| clip(&session, MAX_SESSION_ID_BYTES)),
    }
}

/// Clip to at most `max` bytes without splitting a UTF-8 sequence.
fn clip(text: &str, max: usize) -> String {
    if text.len() <= max {
        return text.to_owned();
    }
    let mut end = max;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    text[..end].to_owned()
}

/// Read-path redaction: URL credentials never leave the projection.
/// `scheme://user:pass@host/path` loses its authority userinfo (the last
/// `@` before the path wins, matching RFC 3986 where userinfo cannot
/// contain an unescaped `@`). Non-URL text passes the same clip so
/// oversized free text cannot bloat responses.
fn sanitize_text(raw: &str, max: usize) -> String {
    let trimmed = raw.trim();
    let Some(scheme_end) = trimmed.find("://") else {
        return clip(trimmed, max);
    };
    let rest = &trimmed[scheme_end + 3..];
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, remainder) = rest.split_at(authority_end);
    match authority.rfind('@') {
        Some(at) => {
            let mut redacted = String::with_capacity(trimmed.len());
            redacted.push_str(&trimmed[..scheme_end + 3]);
            redacted.push_str(&authority[at + 1..]);
            redacted.push_str(remainder);
            clip(&redacted, max)
        }
        None => clip(trimmed, max),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cursor_roundtrips_and_refuses_garbage() {
        let time = DateTime::parse_from_rfc3339("2026-01-02T03:04:05.123456Z")
            .expect("time")
            .with_timezone(&Utc);
        let id = Uuid::now_v7();
        let token = ConnectionCursor { time, id }.encode();
        assert_eq!(token.len(), 48);
        assert_eq!(
            ConnectionCursor::decode(&token).expect("decode"),
            ConnectionCursor { time, id }
        );
        assert!(ConnectionCursor::decode("").is_none());
        assert!(ConnectionCursor::decode(&"z".repeat(48)).is_none());
        assert!(ConnectionCursor::decode("deadbeef").is_none());
    }

    #[test]
    fn url_credentials_never_survive_projection() {
        assert_eq!(
            sanitize_text("https://admin:hunter2@api.internal/v1/x?q=1", 512),
            "https://api.internal/v1/x?q=1"
        );
        assert_eq!(
            sanitize_text("proxy at https://svc:pw@registry.example.com", 512),
            "proxy at https://registry.example.com"
        );
        // The userinfo runs up to the LAST `@` before the path.
        assert_eq!(
            sanitize_text("https://svc:pw@registry.example.com", 512),
            "https://registry.example.com"
        );
        // Query strings survive; only the authority userinfo is stripped.
        assert_eq!(
            sanitize_text("http://host:8080/p?token=keep-me", 512),
            "http://host:8080/p?token=keep-me"
        );
        // Non-URL free text passes through (clipped).
        assert_eq!(sanitize_text("  closed by peer  ", 512), "closed by peer");
    }

    #[test]
    fn oversized_free_text_is_clipped_without_splitting_utf8() {
        let wide = "é".repeat(600);
        let clipped = sanitize_text(&wide, MAX_USER_AGENT_BYTES);
        assert!(clipped.len() <= MAX_USER_AGENT_BYTES);
        assert!(clipped.is_char_boundary(clipped.len()));
        let url = format!("https://u:p@host.example/{}", "a".repeat(1024));
        let clipped = sanitize_text(&url, MAX_REASON_BYTES);
        assert!(clipped.len() <= MAX_REASON_BYTES);
        assert!(!clipped.contains("u:p@"));
    }
}
