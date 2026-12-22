//! The apps lane's SQL over `workspace_apps`,
//! `workspace_agent_port_shares`, and `workspace_app_statuses`.
//!
//! Every query is a literal with bound parameters; nothing user-supplied
//! reaches SQL text. Row-to-wire conversion lives with the rows so the
//! handlers stay thin. Visibility (who may open an app) is evaluated in
//! SQL, not in Rust, because it depends on rows (`workspace_app_shares`,
//! organization membership) that the handler has not loaded.

use chrono::{DateTime, Utc};
use serde_json::Value;
use sqlx::PgPool;
use uuid::Uuid;

use libredev_types::apps::{App, AppHealthcheck, AppOpenIn, AppSharingLevel, AppStatus};

use crate::{ApiError, AppState};

fn internal(message: impl Into<String>) -> ApiError {
    ApiError::from(libredev_common::Error::internal(message))
}

fn db_err(context: &str, error: sqlx::Error) -> ApiError {
    tracing::error!(context, %error, "apps database failure");
    match error {
        sqlx::Error::Database(database) if database.code().is_some_and(|code| code == "23505") => {
            ApiError::from(libredev_common::Error::conflict(
                "A row with these unique values already exists.",
            ))
        }
        _ => internal("apps database failure"),
    }
}

/// The pool or the crate's honest 503 shape (same funnel the workspaces
/// service uses).
pub(crate) fn pool(state: &AppState) -> Result<PgPool, ApiError> {
    state
        .db
        .clone()
        .ok_or_else(|| internal("The apps API requires a database connection."))
}

/// Agent registration input (the agent/template-declared fields). Sharing
/// level is deliberately absent: it is user configuration applied through
/// PATCH, never re-declared by the agent (spec 09 "Access control").
#[derive(Debug, Clone)]
pub(crate) struct Registration<'a> {
    pub slug: &'a str,
    pub display_name: &'a str,
    pub icon: &'a str,
    pub command: Option<&'a str>,
    pub url: Option<&'a str>,
    pub external: bool,
    pub subdomain: bool,
    pub healthcheck_url: Option<&'a str>,
    pub healthcheck_interval_ms: i64,
    pub healthcheck_threshold: i32,
    pub headers: Value,
    pub tooltip: &'a str,
    pub hidden: bool,
    pub open_in: &'a str,
}

/// User PATCH input; `None` keeps the stored value.
#[derive(Debug, Clone, Default)]
pub(crate) struct AppPatch {
    pub display_name: Option<String>,
    pub icon: Option<String>,
    pub command: Option<String>,
    pub url: Option<String>,
    pub external: Option<bool>,
    pub subdomain: Option<bool>,
    pub sharing_level: Option<AppSharingLevel>,
    pub healthcheck_url: Option<String>,
    pub healthcheck_interval_ms: Option<i64>,
    pub healthcheck_threshold: Option<i32>,
    pub tooltip: Option<String>,
    pub hidden: Option<bool>,
    pub open_in: Option<AppOpenIn>,
    /// Nested option: outer `None` keeps the stored group, `Some(None)`
    /// clears it, `Some(Some(g))` sets it.
    #[allow(clippy::option_option)] // PATCH semantics documented above
    pub display_group: Option<Option<String>>,
    /// `Some(false)` disables the app (health `disabled`); `Some(true)`
    /// re-enables it and hands health back to the agent.
    pub enabled: Option<bool>,
}

/// One `workspace_apps` row with its agent's workspace coordinates.
/// Exported (through the module root) as part of the proxy seam:
/// [`ResolvedRef`](crate::apps::ResolvedRef) hands one to the proxy lane.
#[derive(sqlx::FromRow, Debug, Clone)]
#[allow(clippy::struct_field_names)] // fields mirror the workspace_apps column names
#[allow(clippy::struct_excessive_bools)] // share/visibility flag columns, one bool each
pub struct AppRow {
    pub id: Uuid,
    pub agent_id: Uuid,
    pub slug: String,
    pub display_name: String,
    pub icon: String,
    pub command: String,
    pub url: String,
    pub external: bool,
    pub subdomain: bool,
    pub sharing_level: String,
    pub healthcheck_url: String,
    pub healthcheck_interval_secs: f64,
    pub healthcheck_threshold: i32,
    pub tooltip: String,
    pub hidden: bool,
    pub open_in: String,
    pub health: String,
    pub display_group: Option<String>,
    pub workspace_id: Uuid,
    pub owner_id: Uuid,
    pub organization_id: Uuid,
    pub agent_live: bool,
}

/// SELECT list for every app read; column names must match [`AppRow`]'s
/// fields. Joins are named by [`APP_JOINS`].
const APP_COLS: &str = "a.id, a.agent_id, a.slug, a.display_name, a.icon, a.command, a.url, \
    a.external, a.subdomain, a.sharing_level, a.healthcheck_url, \
    EXTRACT(EPOCH FROM a.healthcheck_interval)::float8 AS healthcheck_interval_secs, \
    a.healthcheck_threshold, a.tooltip, a.hidden, a.open_in, a.health, a.display_group, \
    w.id AS workspace_id, w.owner_id, w.organization_id, \
    (ag.first_connected_at IS NOT NULL AND ag.disconnected_at IS NULL) AS agent_live";

/// The join chain shared by every app read. The `users` join is only used
/// by the username-keyed resolve predicate but stays in the shared chain
/// so every query reads the same row shape.
const APP_JOINS: &str = "JOIN workspace_agents ag ON ag.id = a.agent_id AND ag.deleted_at IS NULL \
    JOIN workspace_resources r ON r.id = ag.resource_id \
    JOIN workspace_builds wb ON wb.job_id = r.job_id \
    JOIN workspaces w ON w.id = wb.workspace_id AND w.deleted_at IS NULL \
    JOIN users u ON u.id = w.owner_id";

/// Restrict the joined build to the workspace's latest one, so apps,
/// workspace coordinates, and liveness all describe what is running now.
const LATEST_BUILD: &str = "AND wb.build_number = \
    (SELECT MAX(b2.build_number) FROM workspace_builds b2 WHERE b2.workspace_id = w.id)";

/// Decode a stored `snake_case` enum string onto the wire enum, falling back
/// to the enum's `Unknown` for values newer than this build.
fn wire<T: serde::de::DeserializeOwned>(raw: &str) -> T {
    serde_json::from_value(Value::String(raw.to_owned()))
        .unwrap_or_else(|_| serde_json::from_str("\"unknown\"").expect("\"unknown\" decodes"))
}

impl AppRow {
    /// Convert to the wire DTO. The live status list is merged separately
    /// from `workspace_app_statuses` by the callers that surface it.
    #[must_use]
    pub(crate) fn to_app(&self) -> App {
        let healthcheck = (!self.healthcheck_url.is_empty()).then(|| AppHealthcheck {
            url: self.healthcheck_url.clone(),
            interval_ms: libredev_common::numbers::f64_to_i64_saturating(
                self.healthcheck_interval_secs * 1000.0,
            ),
            threshold: self.healthcheck_threshold,
        });
        App {
            id: self.id,
            slug: self.slug.clone(),
            url: (!self.url.is_empty()).then(|| self.url.clone()),
            external: self.external,
            display_name: self.display_name.clone(),
            command: (!self.command.is_empty()).then(|| self.command.clone()),
            icon: self.icon.clone(),
            subdomain: self.subdomain,
            // The full wildcard hostname needs the deployment's wildcard
            // zone; the dashboard composes `{slug}--{workspace}--{owner}`
            // itself, so no hostname is invented here.
            subdomain_name: None,
            sharing_level: wire(&self.sharing_level),
            healthcheck,
            health: wire(&self.health),
            group: self.display_group.clone(),
            hidden: self.hidden,
            open_in: wire(&self.open_in),
            tooltip: self.tooltip.clone(),
            statuses: Vec::new(),
        }
    }
}

/// The agent's workspace coordinates (the same join the terminal dial
/// facts use; liveness and display fields ride on [`AppRow`] instead).
#[derive(sqlx::FromRow, Debug, Clone)]
#[allow(clippy::struct_field_names)] // fields mirror the owner-scope column names
pub(crate) struct AgentFacts {
    pub workspace_id: Uuid,
    pub owner_id: Uuid,
    pub organization_id: Uuid,
}

pub(crate) async fn agent_facts(
    db: &PgPool,
    agent_id: Uuid,
) -> Result<Option<AgentFacts>, ApiError> {
    let sql = "SELECT w.id AS workspace_id, w.owner_id, w.organization_id \
         FROM workspace_agents a \
         JOIN workspace_resources r ON r.id = a.resource_id \
         JOIN workspace_builds wb ON wb.job_id = r.job_id \
         JOIN workspaces w ON w.id = wb.workspace_id AND w.deleted_at IS NULL \
         WHERE a.id = $1 AND a.deleted_at IS NULL";
    sqlx::query_as::<_, AgentFacts>(sql)
        .bind(agent_id)
        .fetch_optional(db)
        .await
        .map_err(|error| db_err("apps:agent_facts", error))
}

/// Insert-or-refresh the agent-declared fields of an app, then re-read the
/// row with its workspace coordinates ([`get_app`]). `sharing_level` is
/// never written here: the column default (`owner`) applies on first
/// insert and later registration never overwrites it, because sharing is
/// user configuration applied via PATCH and a re-register must not
/// silently widen or narrow it (spec 09 "Access control"). The schema has
/// no foreign keys, so the caller must have verified the agent via
/// [`agent_facts`] first.
pub(crate) async fn upsert_app(
    db: &PgPool,
    agent_id: Uuid,
    registration: &Registration<'_>,
) -> Result<Option<AppRow>, ApiError> {
    let sql = "INSERT INTO workspace_apps \
         (agent_id, slug, display_name, icon, command, url, external, subdomain, \
          healthcheck_url, healthcheck_interval, healthcheck_threshold, headers, tooltip, \
          hidden, open_in) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, \
                 make_interval(secs => $10::double precision / 1000.0), $11, $12, $13, $14, $15) \
         ON CONFLICT (agent_id, slug) WHERE deleted_at IS NULL DO UPDATE SET \
            display_name = EXCLUDED.display_name, \
            icon = EXCLUDED.icon, \
            command = EXCLUDED.command, \
            url = EXCLUDED.url, \
            external = EXCLUDED.external, \
            subdomain = EXCLUDED.subdomain, \
            healthcheck_url = EXCLUDED.healthcheck_url, \
            healthcheck_interval = EXCLUDED.healthcheck_interval, \
            healthcheck_threshold = EXCLUDED.healthcheck_threshold, \
            headers = EXCLUDED.headers, \
            tooltip = EXCLUDED.tooltip, \
            hidden = EXCLUDED.hidden, \
            open_in = EXCLUDED.open_in, \
            error = '', \
            updated_at = now()";
    sqlx::query(sql)
        .bind(agent_id)
        .bind(registration.slug)
        .bind(registration.display_name)
        .bind(registration.icon)
        .bind(registration.command.unwrap_or(""))
        .bind(registration.url.unwrap_or(""))
        .bind(registration.external)
        .bind(registration.subdomain)
        .bind(registration.healthcheck_url.unwrap_or(""))
        .bind(registration.healthcheck_interval_ms)
        .bind(registration.healthcheck_threshold)
        .bind(&registration.headers)
        .bind(registration.tooltip)
        .bind(registration.hidden)
        .bind(registration.open_in)
        .execute(db)
        .await
        .map_err(|error| db_err("apps:upsert_app", error))?;
    get_app(db, agent_id, registration.slug).await
}

pub(crate) async fn get_app(
    db: &PgPool,
    agent_id: Uuid,
    slug: &str,
) -> Result<Option<AppRow>, ApiError> {
    let sql = format!(
        "SELECT {APP_COLS} FROM workspace_apps AS a {APP_JOINS} \
         WHERE a.agent_id = $1 AND a.slug = $2 AND a.deleted_at IS NULL {LATEST_BUILD}"
    );
    sqlx::query_as::<_, AppRow>(sqlx::AssertSqlSafe(sql))
        .bind(agent_id)
        .bind(slug)
        .fetch_optional(db)
        .await
        .map_err(|error| db_err("apps:get_app", error))
}

/// The sharing/share visibility predicate, shared by the list and the
/// host-facing resolve. `$CALLER` is the viewer's user id and may be NULL
/// for anonymous hosts: `public` apps admit anyone, `authenticated` and
/// `organization` apps require an identified viewer, `owner` (and every
/// non-subdomain app) only admits the workspace owner or an explicit
/// share. The whole expression is COALESCE-wrapped so the boolean column
/// is never NULL.
const CAN_READ: &str = "COALESCE(w.owner_id = $CALLER \
    OR (a.subdomain AND CASE a.sharing_level \
          WHEN 'public' THEN true \
          WHEN 'authenticated' THEN $CALLER::uuid IS NOT NULL \
          WHEN 'organization' THEN EXISTS ( \
              SELECT 1 FROM organization_members om \
              WHERE om.organization_id = w.organization_id AND om.user_id = $CALLER) \
          ELSE false END) \
    OR EXISTS ( \
        SELECT 1 FROM workspace_app_shares s \
        WHERE s.app_id = a.id AND s.deleted_at IS NULL \
          AND (s.user_id = $CALLER OR s.group_id IN ( \
              SELECT gm.group_id FROM group_members gm WHERE gm.user_id = $CALLER)) \
          AND (s.expires_at IS NULL OR s.expires_at > now())), false)";

/// List the apps of an agent as visible to `caller`: the workspace owner
/// sees everything; everyone else sees subdomain apps whose sharing level
/// (or an explicit share) admits them.
pub(crate) async fn list_visible_apps(
    db: &PgPool,
    agent_id: Uuid,
    caller: Uuid,
) -> Result<Vec<AppRow>, ApiError> {
    // Constant SQL fragment (SCREAMING_SNAKE marks it interpolation-safe
    // for the spec 18 SQL-builder gate).
    #[allow(non_snake_case)]
    let CAN_READ_SQL = CAN_READ.replace("$CALLER", "$2");
    let sql = format!(
        "SELECT {APP_COLS}, {CAN_READ_SQL} AS can_read \
         FROM workspace_apps AS a {APP_JOINS} \
         WHERE a.agent_id = $1 AND a.deleted_at IS NULL {LATEST_BUILD} AND {CAN_READ_SQL} \
         ORDER BY a.display_order, lower(a.display_name)"
    );
    sqlx::query_as::<_, AppRow>(sqlx::AssertSqlSafe(sql))
        .bind(agent_id)
        .bind(caller)
        .fetch_all(db)
        .await
        .map_err(|error| db_err("apps:list_visible_apps", error))
}

/// The newest status row per app of an agent (spec 16 `App.statuses`
/// surfaces at most the current state per app).
pub(crate) async fn latest_statuses(
    db: &PgPool,
    agent_id: Uuid,
) -> Result<Vec<AppStatus>, ApiError> {
    #[derive(sqlx::FromRow)]
    struct StatusRow {
        id: Uuid,
        workspace_id: Uuid,
        agent_id: Uuid,
        app_id: Uuid,
        state: String,
        message: String,
        uri: String,
        created_at: DateTime<Utc>,
    }
    let sql = "SELECT DISTINCT ON (app_id) id, workspace_id, agent_id, app_id, state, message, \
               COALESCE(uri, '') AS uri, created_at \
               FROM workspace_app_statuses WHERE agent_id = $1 ORDER BY app_id, created_at DESC";
    sqlx::query_as::<_, StatusRow>(sql)
        .bind(agent_id)
        .fetch_all(db)
        .await
        .map(|rows| {
            rows.into_iter()
                .map(|row| AppStatus {
                    id: row.id.as_hyphenated().to_string(),
                    created_at: row.created_at,
                    workspace_id: row.workspace_id,
                    agent_id: row.agent_id,
                    app_id: row.app_id,
                    state: wire(&row.state),
                    message: row.message,
                    uri: row.uri,
                })
                .collect()
        })
        .map_err(|error| db_err("apps:latest_statuses", error))
}

/// PATCH an app (the user-managed fields plus enable/disable). The row is
/// read first by the handler (404/visibility), so this write applies the
/// merged values unconditionally.
pub(crate) async fn patch_app(
    db: &PgPool,
    agent_id: Uuid,
    slug: &str,
    patch: &AppPatch,
) -> Result<Option<AppRow>, ApiError> {
    let health = match patch.enabled {
        Some(false) => "disabled",
        Some(true) => "initializing",
        None => "unchanged",
    };
    let sharing = patch.sharing_level.map(|level| level.to_string());
    let open_in = patch.open_in.map(|open| open.to_string());
    let sql = "UPDATE workspace_apps AS a SET \
            display_name = COALESCE($3, display_name), \
            icon = COALESCE($4, icon), \
            command = COALESCE($5, command), \
            url = COALESCE($6, url), \
            external = COALESCE($7, external), \
            subdomain = COALESCE($8, subdomain), \
            sharing_level = COALESCE($9, sharing_level), \
            healthcheck_url = COALESCE($10, healthcheck_url), \
            healthcheck_interval = COALESCE( \
                make_interval(secs => $11::double precision / 1000.0), healthcheck_interval), \
            healthcheck_threshold = COALESCE($12, healthcheck_threshold), \
            tooltip = COALESCE($13, tooltip), \
            hidden = COALESCE($14, hidden), \
            open_in = COALESCE($15, open_in), \
            display_group = CASE WHEN $17 THEN $18 ELSE display_group END, \
            health = CASE WHEN $16 = 'unchanged' THEN health ELSE $16 END, \
            updated_at = now() \
         WHERE a.agent_id = $1 AND a.slug = $2 AND a.deleted_at IS NULL \
         RETURNING id";
    let updated: Option<(Uuid,)> = sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(agent_id)
        .bind(slug)
        .bind(patch.display_name.as_deref())
        .bind(patch.icon.as_deref())
        .bind(patch.command.as_deref())
        .bind(patch.url.as_deref())
        .bind(patch.external)
        .bind(patch.subdomain)
        .bind(sharing.as_deref())
        .bind(patch.healthcheck_url.as_deref())
        .bind(patch.healthcheck_interval_ms)
        .bind(patch.healthcheck_threshold)
        .bind(patch.tooltip.as_deref())
        .bind(patch.hidden)
        .bind(open_in.as_deref())
        .bind(health)
        .bind(patch.display_group.is_some())
        .bind(patch.display_group.as_ref().map(Option::as_deref))
        .fetch_optional(db)
        .await
        .map_err(|error| db_err("apps:patch_app", error))?;
    match updated {
        Some((_,)) => get_app(db, agent_id, slug).await,
        None => Ok(None),
    }
}

/// Soft-delete an app row (the unique index keeps the slug available for a
/// later re-registration).
pub(crate) async fn delete_app(db: &PgPool, agent_id: Uuid, slug: &str) -> Result<bool, ApiError> {
    let sql = "UPDATE workspace_apps SET deleted_at = now() \
               WHERE agent_id = $1 AND slug = $2 AND deleted_at IS NULL RETURNING id";
    let row: Option<(Uuid,)> = sqlx::query_as(sql)
        .bind(agent_id)
        .bind(slug)
        .fetch_optional(db)
        .await
        .map_err(|error| db_err("apps:delete_app", error))?;
    Ok(row.is_some())
}

/// A subdomain app resolved from wildcard-host labels, with the caller's
/// visibility verdict and the coordinates the proxy dials against.
#[derive(Debug, Clone)]
pub struct ResolvedApp {
    pub app: AppRow,
    /// Whether the caller's identity satisfies the app's sharing level (or
    /// an explicit share). Computed in SQL by [`CAN_READ`].
    pub can_read: bool,
}

pub(crate) async fn resolve_by_slug(
    db: &PgPool,
    owner_username: &str,
    workspace_name: &str,
    agent: Option<&str>,
    slug: &str,
    caller: Option<Uuid>,
) -> Result<Option<ResolvedApp>, ApiError> {
    #[derive(sqlx::FromRow)]
    struct Flagged {
        #[sqlx(flatten)]
        row: AppRow,
        can_read: bool,
    }
    // Constant SQL fragment (SCREAMING_SNAKE marks it interpolation-safe
    // for the spec 18 SQL-builder gate).
    #[allow(non_snake_case)]
    let CAN_READ_SELECT = CAN_READ.replace("$CALLER", "$5");
    // The path grammar's optional `.{agent}` segment pins which agent's
    // app answers when a workspace has more than one.
    let sql = format!(
        "SELECT {APP_COLS}, {CAN_READ_SELECT} AS can_read \
         FROM workspace_apps AS a {APP_JOINS} \
         WHERE lower(u.username) = lower($1) AND lower(w.name) = lower($2) AND a.slug = $4 \
           AND ($3::text IS NULL OR lower(ag.name) = lower($3)) \
           AND a.deleted_at IS NULL {LATEST_BUILD}"
    );
    sqlx::query_as::<_, Flagged>(sqlx::AssertSqlSafe(sql))
        .bind(owner_username)
        .bind(workspace_name)
        .bind(agent)
        .bind(slug)
        .bind(caller)
        .fetch_optional(db)
        .await
        .map(|flagged| {
            flagged.map(|flagged| ResolvedApp {
                app: flagged.row,
                can_read: flagged.can_read,
            })
        })
        .map_err(|error| db_err("apps:resolve_by_slug", error))
}

/// One `workspace_agent_port_shares` row with the coordinates needed to
/// enforce its share level for a specific caller and to dial the shared
/// port: the agent row of the workspace's *latest* build (shares naming an
/// agent that no longer exists in the current build resolve to nothing)
/// plus its liveness.
#[derive(Debug, Clone, sqlx::FromRow)]
pub(crate) struct PortShareRow {
    pub workspace_id: Uuid,
    pub owner_id: Uuid,
    pub organization_id: Uuid,
    pub share_level: String,
    pub agent_id: Uuid,
    pub agent_live: bool,
}

/// Resolve `{port}{s?}--{agent}--{workspace}--{owner}` host labels to the
/// port-share row that (if any) exposes them. The handler maps
/// `share_level` onto the caller verdict (`owner`-level shares go through
/// the RBAC engine's owner fast-path; `organization` adds the membership
/// check; `authenticated`/`public` need nothing more).
pub(crate) async fn resolve_port_share(
    db: &PgPool,
    owner_username: &str,
    workspace_name: &str,
    agent_name: &str,
    port: i32,
) -> Result<Option<PortShareRow>, ApiError> {
    let sql = "SELECT w.id AS workspace_id, w.owner_id, w.organization_id, \
         ps.share_level::text AS share_level, ag.id AS agent_id, \
         (ag.first_connected_at IS NOT NULL AND ag.disconnected_at IS NULL) AS agent_live \
         FROM workspace_agent_port_shares ps \
         JOIN workspace_agents ag ON ag.name = $3 AND ag.deleted_at IS NULL \
         JOIN workspace_resources r ON r.id = ag.resource_id \
         JOIN workspace_builds wb ON wb.job_id = r.job_id \
         JOIN workspaces w ON w.id = wb.workspace_id AND w.deleted_at IS NULL \
         JOIN users u ON u.id = w.owner_id \
         WHERE lower(u.username) = lower($1) AND lower(w.name) = lower($2) AND ps.port = $4 \
           AND ps.workspace_id = w.id AND ps.agent_name = ag.name \
           AND wb.build_number = (SELECT MAX(b2.build_number) FROM workspace_builds b2 \
                                  WHERE b2.workspace_id = w.id)";
    sqlx::query_as::<_, PortShareRow>(sql)
        .bind(owner_username)
        .bind(workspace_name)
        .bind(agent_name)
        .bind(port)
        .fetch_optional(db)
        .await
        .map_err(|error| db_err("apps:resolve_port_share", error))
}

/// True when `user` belongs to `organization` (the gate for
/// organization-level app and port sharing).
pub(crate) async fn is_org_member(
    db: &PgPool,
    organization_id: Uuid,
    user: Uuid,
) -> Result<bool, ApiError> {
    let sql = "SELECT true FROM organization_members WHERE organization_id = $1 AND user_id = $2";
    sqlx::query(sql)
        .bind(organization_id)
        .bind(user)
        .fetch_optional(db)
        .await
        .map(|row| row.is_some())
        .map_err(|error| db_err("apps:is_org_member", error))
}

/// Workspace coordinates needed to authorize port-share management.
#[derive(sqlx::FromRow, Debug, Clone)]
pub(crate) struct WorkspaceFacts {
    pub id: Uuid,
    pub owner_id: Uuid,
    pub organization_id: Uuid,
}

/// True when an agent named `agent_name` exists in the workspace's
/// *latest* build (the check that keeps port shares from naming foreign
/// or stale agents: a share must name something a dialer can reach now).
pub(crate) async fn agent_in_workspace(
    db: &PgPool,
    workspace_id: Uuid,
    agent_name: &str,
) -> Result<bool, ApiError> {
    let sql = "SELECT true FROM workspace_agents ag \
               JOIN workspace_resources r ON r.id = ag.resource_id \
               JOIN workspace_builds wb ON wb.job_id = r.job_id \
               WHERE wb.workspace_id = $1 AND ag.name = $2 AND ag.deleted_at IS NULL \
                 AND wb.build_number = (SELECT MAX(b2.build_number) FROM workspace_builds b2 \
                                        WHERE b2.workspace_id = $1)";
    sqlx::query(sql)
        .bind(workspace_id)
        .bind(agent_name)
        .fetch_optional(db)
        .await
        .map(|row| row.is_some())
        .map_err(|error| db_err("apps:agent_in_workspace", error))
}

pub(crate) async fn workspace_facts(
    db: &PgPool,
    workspace_id: Uuid,
) -> Result<Option<WorkspaceFacts>, ApiError> {
    let sql = "SELECT id, name, owner_id, organization_id FROM workspaces \
               WHERE id = $1 AND deleted_at IS NULL";
    sqlx::query_as::<_, WorkspaceFacts>(sql)
        .bind(workspace_id)
        .fetch_optional(db)
        .await
        .map_err(|error| db_err("apps:workspace_facts", error))
}

/// The wire shape of a port share (libredev-types has no `PortShare` DTO;
/// recorded in HANDOFFS for the types lane).
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct PortShareView {
    pub workspace_id: Uuid,
    pub agent_name: String,
    pub port: i32,
    pub share_level: AppSharingLevel,
    pub protocol: String,
}

#[derive(sqlx::FromRow)]
struct PortShareStoreRow {
    workspace_id: Uuid,
    agent_name: String,
    port: i32,
    share_level: String,
    protocol: String,
}

impl PortShareStoreRow {
    fn to_view(&self) -> PortShareView {
        PortShareView {
            workspace_id: self.workspace_id,
            agent_name: self.agent_name.clone(),
            port: self.port,
            share_level: wire(&self.share_level),
            protocol: self.protocol.clone(),
        }
    }
}

pub(crate) async fn list_port_shares(
    db: &PgPool,
    workspace_id: Uuid,
) -> Result<Vec<PortShareView>, ApiError> {
    let sql = "SELECT workspace_id, agent_name, port, share_level::text AS share_level, protocol \
               FROM workspace_agent_port_shares WHERE workspace_id = $1 \
               ORDER BY agent_name, port";
    sqlx::query_as::<_, PortShareStoreRow>(sql)
        .bind(workspace_id)
        .fetch_all(db)
        .await
        .map(|rows| rows.iter().map(PortShareStoreRow::to_view).collect())
        .map_err(|error| db_err("apps:list_port_shares", error))
}

/// Insert-or-replace one share. `agent_name` must belong to the workspace
/// (checked by the caller against `workspace_facts` + the agent store).
pub(crate) async fn upsert_port_share(
    db: &PgPool,
    workspace_id: Uuid,
    agent_name: &str,
    port: i32,
    share_level: AppSharingLevel,
    protocol: &str,
) -> Result<PortShareView, ApiError> {
    let sql = "INSERT INTO workspace_agent_port_shares \
               (workspace_id, agent_name, port, share_level, protocol) \
               VALUES ($1, $2, $3, $4::app_sharing_level, $5) \
               ON CONFLICT (workspace_id, agent_name, port) DO UPDATE SET \
                 share_level = EXCLUDED.share_level, protocol = EXCLUDED.protocol \
               RETURNING workspace_id, agent_name, port, share_level::text AS share_level, protocol";
    let row = sqlx::query_as::<_, PortShareStoreRow>(sql)
        .bind(workspace_id)
        .bind(agent_name)
        .bind(port)
        .bind(share_level.to_string())
        .bind(protocol)
        .fetch_one(db)
        .await
        .map_err(|error| db_err("apps:upsert_port_share", error))?;
    Ok(row.to_view())
}

pub(crate) async fn delete_port_share(
    db: &PgPool,
    workspace_id: Uuid,
    agent_name: &str,
    port: i32,
) -> Result<Option<PortShareView>, ApiError> {
    let sql = "DELETE FROM workspace_agent_port_shares \
               WHERE workspace_id = $1 AND agent_name = $2 AND port = $3 \
               RETURNING workspace_id, agent_name, port, share_level::text AS share_level, protocol";
    let row = sqlx::query_as::<_, PortShareStoreRow>(sql)
        .bind(workspace_id)
        .bind(agent_name)
        .bind(port)
        .fetch_optional(db)
        .await
        .map_err(|error| db_err("apps:delete_port_share", error))?;
    Ok(row.as_ref().map(PortShareStoreRow::to_view))
}

/// Record one app status transition reported by the agent
/// (`POST /api/v1/agent/app-status`). The row is advisory: `latest_statuses`
/// surfaces only the newest row per app, and no reading path depends on
/// history. `state` must already be validated against the `AppStatusState`
/// vocabulary.
pub(crate) async fn insert_app_status(
    db: &PgPool,
    workspace_id: Uuid,
    agent_id: Uuid,
    app_id: Uuid,
    state: &str,
    message: &str,
    uri: Option<&str>,
) -> Result<(), ApiError> {
    let sql = "INSERT INTO workspace_app_statuses \
               (agent_id, app_id, workspace_id, state, message, uri) \
               VALUES ($1, $2, $3, $4, $5, $6)";
    sqlx::query(sql)
        .bind(agent_id)
        .bind(app_id)
        .bind(workspace_id)
        .bind(state)
        .bind(message)
        .bind(uri.filter(|uri| !uri.is_empty()))
        .execute(db)
        .await
        .map_err(|error| db_err("apps:insert_app_status", error))?;
    Ok(())
}

/// True when an app row belongs to `agent_id` (the agent-scoped status
/// report's existence check; foreign or deleted apps read as not-found).
pub(crate) async fn app_owned_by_agent(
    db: &PgPool,
    agent_id: Uuid,
    app_id: Uuid,
) -> Result<bool, ApiError> {
    let sql =
        "SELECT true FROM workspace_apps WHERE id = $1 AND agent_id = $2 AND deleted_at IS NULL";
    sqlx::query(sql)
        .bind(app_id)
        .bind(agent_id)
        .fetch_optional(db)
        .await
        .map(|row| row.is_some())
        .map_err(|error| db_err("apps:app_owned_by_agent", error))
}

/// One proxied app session recorded in `workspace_app_stats`. Each
/// dial-through request opens one row (`requests` is 1); the row's
/// `session_ended_at` closes when the proxied response finishes, which is
/// what makes connect/disconnect visible in the database.
pub(crate) async fn start_app_session(
    db: &PgPool,
    session_id: Uuid,
    user_id: Option<Uuid>,
    workspace_id: Uuid,
    agent_id: Uuid,
    access_method: &str,
    slug_or_port: &str,
) -> Result<(), ApiError> {
    let sql = "INSERT INTO workspace_app_stats \
               (user_id, workspace_id, agent_id, access_method, slug_or_port, session_id, \
                session_started_at, requests) \
               VALUES ($1, $2, $3, $4, $5, $6, now(), 1)";
    sqlx::query(sql)
        .bind(user_id)
        .bind(workspace_id)
        .bind(agent_id)
        .bind(access_method)
        .bind(slug_or_port)
        .bind(session_id)
        .execute(db)
        .await
        .map_err(|error| db_err("apps:start_app_session", error))?;
    Ok(())
}

/// Close one proxied session row. Best-effort by contract: callers log the
/// failure and keep serving (the session was already visible from the
/// start row).
pub(crate) async fn end_app_session(db: &PgPool, session_id: Uuid) -> Result<(), ApiError> {
    let sql = "UPDATE workspace_app_stats SET session_ended_at = now() \
               WHERE session_id = $1 AND session_ended_at IS NULL";
    sqlx::query(sql)
        .bind(session_id)
        .execute(db)
        .await
        .map_err(|error| db_err("apps:end_app_session", error))?;
    Ok(())
}
