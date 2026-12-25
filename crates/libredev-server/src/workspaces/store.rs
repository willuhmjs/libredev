//! Workspace, template, and authorization queries.

use chrono::{DateTime, Utc};
use libredev_proto::provisioner::v1 as pb;
use prost::Message as _;
use sqlx::postgres::PgRow;
use sqlx::{PgPool, Postgres, Row, Transaction};
use uuid::Uuid;

/// Maps storage failures into the crate error with a context string.
pub(crate) fn db_err(context: &'static str, error: sqlx::Error) -> libredev_common::Error {
    libredev_common::Error::from_source(context, Box::new(error))
}

#[derive(Debug, Clone)]
pub(crate) struct WorkspaceRow {
    pub id: Uuid,
    pub organization_id: Uuid,
    pub owner_id: Uuid,
    pub template_id: Uuid,
    pub name: String,
    pub autostart_cron: Option<String>,
    pub auto_stop_ttl_ms: Option<i64>,
    pub update_policy: String,
    pub lock_autostart: bool,
    pub lock_autostop: bool,
    pub lock_updates: bool,
    pub user_acl: serde_json::Value,
    pub group_acl: serde_json::Value,
    pub last_used_at: DateTime<Utc>,
    pub next_start_at: Option<DateTime<Utc>>,
    pub dormant_at: Option<DateTime<Utc>>,
    pub deleting_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub is_prebuild: bool,
    pub favorite: bool,
    pub owner_username: String,
    pub owner_name: String,
    pub owner_avatar_url: String,
    pub template_name: String,
    /// The template's current active version, joined so views can answer the
    /// honest `outdated` flag without a per-row template fetch.
    pub template_active_version_id: Option<Uuid>,
}

#[derive(Debug, Clone)]
pub(crate) struct TemplateRow {
    pub id: Uuid,
    pub organization_id: Uuid,
    pub created_by: Uuid,
    pub user_acl: serde_json::Value,
    pub group_acl: serde_json::Value,
    pub name: String,
    pub provisioner: String,
    pub active_version_id: Option<Uuid>,
    pub default_ttl_ms: i64,
    pub allow_user_autostart: bool,
    pub allow_user_autostop: bool,
    pub allow_renames: bool,
    /// Lifecycle deprecation marker: empty while the template is current.
    /// New workspace creation (direct, preset-backed, or claim-backed)
    /// refuses a deprecated template; existing workspaces keep running.
    pub deprecated_reason: String,
}

#[derive(Debug, Clone)]
pub(crate) struct VersionRow {
    pub id: Uuid,
    pub template_id: Option<Uuid>,
    pub name: String,
    pub import_job_id: Uuid,
}

const WORKSPACE_COLUMNS: &str = "
    w.id, w.organization_id, w.owner_id, w.template_id, w.name,
    w.autostart_cron, w.auto_stop_ttl_ms, w.update_policy::text AS update_policy,
    w.lock_autostart, w.lock_autostop, w.lock_updates, w.user_acl, w.group_acl,
    w.last_used_at, w.next_start_at, w.dormant_at, w.deleting_at,
    w.created_at, w.updated_at, w.is_prebuild, w.favorite,
    u.username AS owner_username, u.name AS owner_name,
    u.avatar_url AS owner_avatar_url, t.name AS template_name,
    t.active_version_id AS template_active_version_id";

fn workspace_from_row(row: &PgRow) -> Result<WorkspaceRow, sqlx::Error> {
    Ok(WorkspaceRow {
        id: row.try_get("id")?,
        organization_id: row.try_get("organization_id")?,
        owner_id: row.try_get("owner_id")?,
        template_id: row.try_get("template_id")?,
        name: row.try_get("name")?,
        autostart_cron: row.try_get("autostart_cron")?,
        auto_stop_ttl_ms: row.try_get("auto_stop_ttl_ms")?,
        update_policy: row.try_get("update_policy")?,
        lock_autostart: row.try_get("lock_autostart")?,
        lock_autostop: row.try_get("lock_autostop")?,
        lock_updates: row.try_get("lock_updates")?,
        user_acl: row.try_get("user_acl")?,
        group_acl: row.try_get("group_acl")?,
        last_used_at: row.try_get("last_used_at")?,
        next_start_at: row.try_get("next_start_at")?,
        dormant_at: row.try_get("dormant_at")?,
        deleting_at: row.try_get("deleting_at")?,
        created_at: row.try_get("created_at")?,
        updated_at: row.try_get("updated_at")?,
        is_prebuild: row.try_get("is_prebuild")?,
        favorite: row.try_get("favorite")?,
        owner_username: row.try_get("owner_username")?,
        owner_name: row.try_get("owner_name")?,
        owner_avatar_url: row.try_get("owner_avatar_url")?,
        template_name: row.try_get("template_name")?,
        template_active_version_id: row.try_get("template_active_version_id")?,
    })
}

/// One live workspace with display joins.
pub(crate) async fn fetch_workspace(
    pool: &PgPool,
    workspace_id: Uuid,
) -> Result<Option<WorkspaceRow>, libredev_common::Error> {
    let sql = format!(
        "SELECT {WORKSPACE_COLUMNS}
         FROM workspaces w
         JOIN users u ON u.id = w.owner_id
         JOIN templates t ON t.id = w.template_id
         WHERE w.id = $1 AND w.deleted_at IS NULL"
    );
    let row = sqlx::query(sqlx::AssertSqlSafe(sql))
        .bind(workspace_id)
        .fetch_optional(pool)
        .await
        .map_err(|error| db_err("fetch workspace", error))?;
    row.as_ref()
        .map(workspace_from_row)
        .transpose()
        .map_err(|error| db_err("decode workspace", error))
}

/// Opaque keyset cursor over the workspace list order `(lower(name), id)`.
/// Packing follows the audit cursor idiom: hex-encoded lowercase name key
/// followed by the 32-hex simple-form workspace id, so the id decodes from
/// the token tail and the name key from the head.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct WorkspaceCursor {
    /// `lower(workspace name)` at the cursor position.
    pub name_key: String,
    /// Workspace id tie-breaker at the cursor position.
    pub id: Uuid,
}

fn encode_hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn decode_hex(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) || !text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&text[index..index + 2], 16).ok())
        .collect()
}

impl WorkspaceCursor {
    /// Encode the keyset pair as the opaque `next_cursor` token.
    pub(crate) fn encode(&self) -> String {
        format!(
            "{}{}",
            encode_hex(self.name_key.as_bytes()),
            self.id.simple()
        )
    }

    /// Decode a token produced by [`Self::encode`]; `None` for anything else.
    pub(crate) fn decode(token: &str) -> Option<Self> {
        let token_len = token.len().checked_sub(32)?;
        let (name_hex, id_hex) = token.split_at(token_len);
        if name_hex.is_empty() {
            return None;
        }
        let name_key = String::from_utf8(decode_hex(name_hex)?).ok()?;
        if name_key.is_empty() {
            return None;
        }
        let id = Uuid::parse_str(id_hex).ok()?;
        Some(Self { name_key, id })
    }
}

/// One bounded candidate batch in workspace list order (`lower(w.name)`, id
/// tie-break). This query deliberately does not choose the visibility scope:
/// the service evaluates owner, organization, role, and ACL facts for every
/// row before paginating. `owner_username` and `name` only narrow candidates;
/// `favorites_only` keeps only the caller's own favorited rows; `viewer_id`
/// makes that scope explicit in SQL rather than relying on the later view
/// projection. `has_external_agent` compares the latest build's projected
/// flag (a workspace with no builds is false), using a correlated scalar
/// subquery rather than a join so one workspace still produces at most one
/// candidate row. `after` is the keyset predicate on the same order.
pub(crate) async fn list_workspaces_batch(
    pool: &PgPool,
    viewer_id: Uuid,
    owner_username: Option<&str>,
    name: Option<&str>,
    favorites_only: bool,
    has_external_agent: Option<bool>,
    after: Option<WorkspaceCursor>,
    limit: i64,
) -> Result<Vec<WorkspaceRow>, libredev_common::Error> {
    use std::fmt::Write as _;

    let mut sql = format!(
        "SELECT {WORKSPACE_COLUMNS}
         FROM workspaces w
         JOIN users u ON u.id = w.owner_id
         JOIN templates t ON t.id = w.template_id
         WHERE w.deleted_at IS NULL"
    );
    let mut index = 1usize;
    if owner_username.is_some() {
        let _ = write!(sql, " AND lower(u.username) = lower(${index})");
        index += 1;
    }
    if name.is_some() {
        let _ = write!(sql, " AND lower(w.name) = lower(${index})");
        index += 1;
    }
    if favorites_only {
        let _ = write!(sql, " AND w.owner_id = ${index} AND w.favorite");
        index += 1;
    }
    if has_external_agent.is_some() {
        let _ = write!(
            sql,
            " AND COALESCE((SELECT b.has_external_agent
                  FROM workspace_builds b
                  WHERE b.workspace_id = w.id
                  ORDER BY b.build_number DESC
                  LIMIT 1), false) = ${index}"
        );
        index += 1;
    }
    if after.is_some() {
        let _ = write!(
            sql,
            " AND (lower(w.name), w.id) > (${index}, ${})",
            index + 1
        );
        index += 2;
    }
    let _ = write!(sql, " ORDER BY lower(w.name), w.id LIMIT ${index}");

    let mut statement = sqlx::query(sqlx::AssertSqlSafe(sql));
    if let Some(owner_username) = owner_username {
        statement = statement.bind(owner_username.to_owned());
    }
    if let Some(name) = name {
        statement = statement.bind(name.to_owned());
    }
    if favorites_only {
        statement = statement.bind(viewer_id);
    }
    if let Some(has_external_agent) = has_external_agent {
        statement = statement.bind(has_external_agent);
    }
    if let Some(cursor) = &after {
        statement = statement.bind(cursor.name_key.clone()).bind(cursor.id);
    }
    let rows = statement
        .bind(limit)
        .fetch_all(pool)
        .await
        .map_err(|error| db_err("list workspaces batch", error))?;
    rows.iter()
        .map(workspace_from_row)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| db_err("decode workspaces", error))
}

/// Locks the workspace for a build enqueue and rejects soft-deleted rows.
pub(crate) async fn lock_workspace_for_update(
    tx: &mut Transaction<'_, Postgres>,
    workspace_id: Uuid,
) -> Result<Option<WorkspaceRow>, libredev_common::Error> {
    let sql = format!(
        "SELECT {WORKSPACE_COLUMNS}
         FROM workspaces w
         JOIN users u ON u.id = w.owner_id
         JOIN templates t ON t.id = w.template_id
         WHERE w.id = $1 AND w.deleted_at IS NULL
         FOR UPDATE OF w"
    );
    let row = sqlx::query(sqlx::AssertSqlSafe(sql))
        .bind(workspace_id)
        .fetch_optional(&mut **tx)
        .await
        .map_err(|error| db_err("lock workspace", error))?;
    row.as_ref()
        .map(workspace_from_row)
        .transpose()
        .map_err(|error| db_err("decode workspace", error))
}

/// Mark or clear dormancy in the caller's transaction. `false` means the row
/// was deleted, became a prebuild, was already dormant on a mark, or no longer
/// exists.
///
/// Marking leaves `last_used_at` untouched and recomputes `deleting_at` from
/// the template's current auto-delete window. Clearing is an explicit wake:
/// it clears both dormancy and its deletion schedule and records activity.
/// `next_start_at` is intentionally left for the scheduler's existing cursor
/// maintenance; marking always suppresses it while dormant.
///
/// The `is_prebuild` predicate is a backstop for callers that do not perform
/// the HTTP prebuild guard.
///
/// # Errors
///
/// Returns a storage error when the transition cannot be executed.
pub(crate) async fn update_workspace_dormancy_tx(
    tx: &mut Transaction<'_, Postgres>,
    workspace_id: Uuid,
    dormant: bool,
    now: DateTime<Utc>,
) -> Result<bool, libredev_common::Error> {
    let row = sqlx::query_scalar::<_, Uuid>(
        "UPDATE workspaces w
         SET dormant_at = CASE WHEN $2 THEN $3 ELSE NULL END,
             last_used_at = CASE WHEN $2 THEN w.last_used_at ELSE $3 END,
             next_start_at = CASE WHEN $2 THEN NULL ELSE w.next_start_at END,
             deleting_at = CASE
                 WHEN $2 AND t.auto_delete_when_dormant_ms > 0
                 THEN $3 + t.auto_delete_when_dormant_ms * interval '1 millisecond'
                 ELSE NULL
             END,
             updated_at = now()
         FROM templates t
         WHERE w.id = $1
           AND t.id = w.template_id
           AND w.deleted_at IS NULL
           AND w.is_prebuild = false
           AND (NOT $2 OR w.dormant_at IS NULL)
         RETURNING w.id",
    )
    .bind(workspace_id)
    .bind(dormant)
    .bind(now)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|error| db_err("update workspace dormancy", error))?;
    Ok(row.is_some())
}

/// Whether the latest build is a delete build. A dormancy auto-delete schedule
/// is not itself a delete build and can therefore still be cancelled by an
/// explicit clear; an actual delete request cannot be revoked here.
///
/// # Errors
///
/// Returns a storage error when the latest build cannot be inspected.
pub(crate) async fn workspace_delete_in_progress_tx(
    tx: &mut Transaction<'_, Postgres>,
    workspace_id: Uuid,
) -> Result<bool, libredev_common::Error> {
    let deleting: bool = sqlx::query_scalar(
        "SELECT EXISTS (
             SELECT 1
             FROM workspace_builds b
             WHERE b.workspace_id = $1
               AND b.transition::text = 'delete'
               AND b.build_number = (
                   SELECT max(latest.build_number)
                   FROM workspace_builds latest
                   WHERE latest.workspace_id = b.workspace_id
               )
         )",
    )
    .bind(workspace_id)
    .fetch_one(&mut **tx)
    .await
    .map_err(|error| db_err("check workspace deletion", error))?;
    Ok(deleting)
}

fn template_from_row(row: &PgRow) -> Result<TemplateRow, sqlx::Error> {
    Ok(TemplateRow {
        id: row.try_get("id")?,
        organization_id: row.try_get("organization_id")?,
        created_by: row.try_get("created_by")?,
        user_acl: row.try_get("user_acl")?,
        group_acl: row.try_get("group_acl")?,
        name: row.try_get("name")?,
        provisioner: row.try_get("provisioner")?,
        active_version_id: row.try_get("active_version_id")?,
        default_ttl_ms: row.try_get("default_ttl_ms")?,
        allow_user_autostart: row.try_get("allow_user_autostart")?,
        allow_user_autostop: row.try_get("allow_user_autostop")?,
        allow_renames: row.try_get("allow_renames")?,
        deprecated_reason: row.try_get("deprecated_reason")?,
    })
}

pub(crate) async fn fetch_template(
    pool: &PgPool,
    template_id: Uuid,
) -> Result<Option<TemplateRow>, libredev_common::Error> {
    let row = sqlx::query(
        "SELECT id, organization_id, created_by, user_acl, group_acl, name,
                provisioner::text AS provisioner, active_version_id, default_ttl_ms,
                allow_user_autostart, allow_user_autostop, allow_renames,
                deprecated_reason
         FROM templates WHERE id = $1 AND deleted_at IS NULL",
    )
    .bind(template_id)
    .fetch_optional(pool)
    .await
    .map_err(|error| db_err("fetch template", error))?;
    row.as_ref()
        .map(template_from_row)
        .transpose()
        .map_err(|error| db_err("decode template", error))
}

fn version_from_row(row: &PgRow) -> Result<VersionRow, sqlx::Error> {
    Ok(VersionRow {
        id: row.try_get("id")?,
        template_id: row.try_get("template_id")?,
        name: row.try_get("name")?,
        import_job_id: row.try_get("import_job_id")?,
    })
}

/// Live template named `name` inside exactly one organization.
///
/// Names are only unique per `(organization_id, lower(name))`
/// (`templates_org_name_active` in the baseline), so a name alone can match
/// rows in several organizations and must never resolve across them. The
/// organization-qualified name match stays case-insensitive (the shared
/// `{param}` resolution idiom), and the probe reads at most two rows: the
/// unique index should make a second row impossible, but if the data ever
/// contradicts it the fetch fails honestly instead of letting a
/// single-row `fetch_optional` silently pick a winner.
pub(crate) async fn fetch_template_by_org_and_name(
    pool: &PgPool,
    organization_id: Uuid,
    name: &str,
) -> Result<Option<TemplateRow>, libredev_common::Error> {
    let rows = sqlx::query(
        "SELECT id, organization_id, created_by, user_acl, group_acl, name,
                provisioner::text AS provisioner, active_version_id, default_ttl_ms,
                allow_user_autostart, allow_user_autostop, allow_renames,
                deprecated_reason
         FROM templates
         WHERE organization_id = $1 AND lower(name) = lower($2) AND deleted_at IS NULL
         LIMIT 2",
    )
    .bind(organization_id)
    .bind(name)
    .fetch_all(pool)
    .await
    .map_err(|error| db_err("fetch template by organization and name", error))?;
    let mut rows = decode_template_rows("organization-qualified template name", rows)?;
    match rows.len() {
        0 => Ok(None),
        1 => Ok(rows.pop()),
        _ => Err(duplicate_template_in_organization()),
    }
}

/// Live templates named `name` whose organizations the available-owners
/// disclosure gate can already see: every organization for a deployment
/// owner, member organizations only for everyone else (the same predicate
/// the handler applies after resolution). At most two rows come back — one
/// to serve, a second only to prove the unscoped name ambiguous. A name that
/// exists solely in foreign organizations returns no rows, so the caller
/// keeps answering the plain 404 that hides those organizations entirely.
pub(crate) async fn fetch_visible_templates_by_name(
    pool: &PgPool,
    name: &str,
    caller_id: Uuid,
    all_organizations: bool,
) -> Result<Vec<TemplateRow>, libredev_common::Error> {
    let rows = sqlx::query(
        "SELECT id, organization_id, created_by, user_acl, group_acl, name,
                provisioner::text AS provisioner, active_version_id, default_ttl_ms,
                allow_user_autostart, allow_user_autostop, allow_renames,
                deprecated_reason
         FROM templates t
         WHERE lower(t.name) = lower($1) AND t.deleted_at IS NULL
           AND ($2 OR EXISTS (SELECT 1 FROM organization_members om
                              WHERE om.organization_id = t.organization_id
                                AND om.user_id = $3))
         ORDER BY t.created_at, t.id
         LIMIT 2",
    )
    .bind(name)
    .bind(all_organizations)
    .bind(caller_id)
    .fetch_all(pool)
    .await
    .map_err(|error| db_err("list visible templates by name", error))?;
    decode_template_rows("visible template name candidates", rows)
}

fn decode_template_rows(
    context: &'static str,
    rows: Vec<PgRow>,
) -> Result<Vec<TemplateRow>, libredev_common::Error> {
    rows.iter()
        .map(template_from_row)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| db_err(context, error))
}

/// Honest refusal for same-organization duplicate rows: unreachable while
/// `templates_org_name_active` holds, but a duplicate must never be resolved
/// by silently picking one of the rows.
fn duplicate_template_in_organization() -> libredev_common::Error {
    libredev_common::Error::conflict(
        "The organization holds more than one live template with this name.",
    )
    .with_detail("address the template by its id")
}

/// A compact active-user row for the available-owners listing: exactly the
/// `UserRef` display fields, no email/hashed-password exposure.
#[derive(Debug, Clone)]
pub(crate) struct OwnerRow {
    pub id: Uuid,
    pub username: String,
    pub name: String,
    pub avatar_url: String,
}

/// Active users that may own a new workspace in `organization` (`None` asks
/// deployment-wide, which only the site-owner branch of the handler uses).
/// Suspended and dormant accounts are excluded: a create handed to them
/// could not be used. Ordering is username so pagination-free listings stay
/// stable.
pub(crate) async fn available_owner_rows(
    pool: &PgPool,
    organization: Option<Uuid>,
    limit: i64,
) -> Result<Vec<OwnerRow>, libredev_common::Error> {
    let rows = if let Some(organization_id) = organization {
        sqlx::query(
            "SELECT u.id, u.username, u.name, u.avatar_url
             FROM users u
             JOIN organization_members om ON om.user_id = u.id
             WHERE om.organization_id = $1 AND u.status = 'active' AND u.deleted_at IS NULL
             ORDER BY lower(u.username) LIMIT $2",
        )
        .bind(organization_id)
        .bind(limit)
        .fetch_all(pool)
        .await
        .map_err(|error| db_err("list organization owner candidates", error))?
    } else {
        sqlx::query(
            "SELECT id, username, name, avatar_url
             FROM users
             WHERE status = 'active' AND deleted_at IS NULL
             ORDER BY lower(username) LIMIT $1",
        )
        .bind(limit)
        .fetch_all(pool)
        .await
        .map_err(|error| db_err("list deployment owner candidates", error))?
    };
    rows.iter()
        .map(|row| {
            Ok(OwnerRow {
                id: row
                    .try_get("id")
                    .map_err(|error| db_err("decode owner candidate id", error))?,
                username: row
                    .try_get("username")
                    .map_err(|error| db_err("decode owner candidate username", error))?,
                name: row
                    .try_get("name")
                    .map_err(|error| db_err("decode owner candidate name", error))?,
                avatar_url: row
                    .try_get("avatar_url")
                    .map_err(|error| db_err("decode owner candidate avatar", error))?,
            })
        })
        .collect()
}

pub(crate) async fn fetch_version(
    pool: &PgPool,
    version_id: Uuid,
) -> Result<Option<VersionRow>, libredev_common::Error> {
    let row = sqlx::query(
        "SELECT id, template_id, name, import_job_id FROM template_versions WHERE id = $1",
    )
    .bind(version_id)
    .fetch_optional(pool)
    .await
    .map_err(|error| db_err("fetch template version", error))?;
    row.as_ref()
        .map(version_from_row)
        .transpose()
        .map_err(|error| db_err("decode template version", error))
}

/// Newest non-archived version of a template (fallback when the workspace's
/// last build version and the template active version are both unset).
pub(crate) async fn latest_version_for_template(
    pool: &PgPool,
    template_id: Uuid,
) -> Result<Option<VersionRow>, libredev_common::Error> {
    let row = sqlx::query(
        "SELECT id, template_id, name, import_job_id FROM template_versions
         WHERE template_id = $1 AND archived = false
         ORDER BY created_at DESC LIMIT 1",
    )
    .bind(template_id)
    .fetch_optional(pool)
    .await
    .map_err(|error| db_err("fetch latest template version", error))?;
    row.as_ref()
        .map(version_from_row)
        .transpose()
        .map_err(|error| db_err("decode template version", error))
}

/// Import job gate (spec 05 create preflight) plus the daemon tagset to copy
/// onto build jobs so tagged daemons keep matching.
pub(crate) async fn import_job_state(
    pool: &PgPool,
    job_id: Uuid,
) -> Result<Option<(String, serde_json::Value)>, libredev_common::Error> {
    let row = sqlx::query(
        "SELECT status::text AS status, workspace_tags FROM provisioner_jobs WHERE id = $1",
    )
    .bind(job_id)
    .fetch_optional(pool)
    .await
    .map_err(|error| db_err("fetch import job state", error))?;
    let Some(row) = row else { return Ok(None) };
    let status = row
        .try_get("status")
        .map_err(|error| db_err("decode import job", error))?;
    let tags = row
        .try_get("workspace_tags")
        .map_err(|error| db_err("decode import job tags", error))?;
    Ok(Some((status, tags)))
}

pub(crate) async fn is_org_member(
    pool: &PgPool,
    user_id: Uuid,
    organization_id: Uuid,
) -> Result<bool, libredev_common::Error> {
    let member: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM organization_members
         WHERE user_id = $1 AND organization_id = $2)",
    )
    .bind(user_id)
    .bind(organization_id)
    .fetch_one(pool)
    .await
    .map_err(|error| libredev_common::Error::from_source("org membership", Box::new(error)))?;
    Ok(member)
}

/// Transaction-bound twin of [`is_org_member`], for decisive membership
/// re-checks that must observe the same snapshot as the rows they authorize
/// (the prebuild claim re-checks this before the ownership rewrite so a
/// membership revoked between the candidate filter and the transaction
/// rolls the claim back instead of landing the workspace).
pub(crate) async fn is_org_member_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    user_id: Uuid,
    organization_id: Uuid,
) -> Result<bool, libredev_common::Error> {
    let member: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM organization_members
         WHERE user_id = $1 AND organization_id = $2)",
    )
    .bind(user_id)
    .bind(organization_id)
    .fetch_one(&mut **tx)
    .await
    .map_err(|error| libredev_common::Error::from_source("org membership (tx)", Box::new(error)))?;
    Ok(member)
}

pub(crate) async fn workspace_name_taken(
    pool: &PgPool,
    owner_id: Uuid,
    name: &str,
) -> Result<bool, libredev_common::Error> {
    let taken: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM workspaces
         WHERE owner_id = $1 AND lower(name) = lower($2) AND deleted_at IS NULL)",
    )
    .bind(owner_id)
    .bind(name)
    .fetch_one(pool)
    .await
    .map_err(|error| {
        libredev_common::Error::from_source("check workspace name", Box::new(error))
    })?;
    Ok(taken)
}

/// Records the workspace's favorite flag on the workspace row (the baseline
/// `workspaces.favorite` column) and wakes the owner's realtime watchers,
/// same transaction discipline as the other workspace mutations.
pub(crate) async fn set_favorite_tx(
    tx: &mut Transaction<'_, Postgres>,
    workspace_id: Uuid,
    favorite: bool,
) -> Result<(), libredev_common::Error> {
    let row = sqlx::query(
        "UPDATE workspaces
         SET favorite = $2, updated_at = now()
         WHERE id = $1 AND deleted_at IS NULL
         RETURNING owner_id",
    )
    .bind(workspace_id)
    .bind(favorite)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|error| db_err("set workspace favorite", error))?;
    if let Some(row) = row {
        crate::realtime::wake::workspace_in_tx(
            tx,
            row.get("owner_id"),
            &crate::realtime::wake::workspace_status(workspace_id),
        )
        .await?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn insert_workspace_tx(
    tx: &mut Transaction<'_, Postgres>,
    workspace_id: Uuid,
    organization_id: Uuid,
    owner_id: Uuid,
    template_id: Uuid,
    name: &str,
    autostart_cron: Option<&str>,
    next_start_at: Option<DateTime<Utc>>,
    auto_stop_ttl_ms: Option<i64>,
    preset_id: Option<Uuid>,
) -> Result<(), libredev_common::Error> {
    sqlx::query(
        "INSERT INTO workspaces (
             id, organization_id, owner_id, template_id, name,
             autostart_cron, next_start_at, auto_stop_ttl_ms, preset_id
         ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
    )
    .bind(workspace_id)
    .bind(organization_id)
    .bind(owner_id)
    .bind(template_id)
    .bind(name)
    .bind(autostart_cron)
    .bind(next_start_at)
    .bind(auto_stop_ttl_ms)
    .bind(preset_id)
    .execute(&mut **tx)
    .await
    .map_err(|error| {
        // Backstop for the pre-insert name check: concurrent creates are the
        // benign race; the loser sees the unique index violation.
        if error
            .as_database_error()
            .is_some_and(|db| db.code().as_deref() == Some("23505"))
        {
            libredev_common::Error::conflict("A workspace with this name already exists.")
                .with_validation("name", "already taken")
        } else {
            libredev_common::Error::from_source("insert workspace", Box::new(error))
        }
    })?;
    Ok(())
}

/// Starting a dormant workspace clears `dormant_at` atomically with the build
/// insert (spec 05); every start also bumps `last_used_at` and advances the
/// cron cursor so a later manual stop cannot reuse an already-consumed start.
pub(crate) async fn mark_workspace_started_tx(
    tx: &mut Transaction<'_, Postgres>,
    workspace_id: Uuid,
) -> Result<(), libredev_common::Error> {
    let (autostart_cron, autostart_block_days): (Option<String>, i16) = sqlx::query_as(
        "SELECT w.autostart_cron, t.autostart_block_days_of_week
         FROM workspaces w JOIN templates t ON t.id = w.template_id
         WHERE w.id = $1 AND w.deleted_at IS NULL",
    )
    .bind(workspace_id)
    .fetch_one(&mut **tx)
    .await
    .map_err(|error| {
        libredev_common::Error::from_source("load workspace autostart", Box::new(error))
    })?;
    let now = Utc::now();
    let next_start_at = autostart_cron.as_deref().and_then(|cron| {
        match super::schedule_policy::next_start_after(cron, now, autostart_block_days as u8) {
            Ok(next) => Some(next),
            Err(error) => {
                // Legacy malformed rows must not make a manual start fail.
                tracing::warn!(%workspace_id, %error, "ignoring invalid workspace autostart cron");
                None
            }
        }
    });
    let row = sqlx::query(
        "UPDATE workspaces
         SET dormant_at = NULL, last_used_at = $2, next_start_at = $3, updated_at = now()
         WHERE id = $1
         RETURNING owner_id",
    )
    .bind(workspace_id)
    .bind(now)
    .bind(next_start_at)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|error| {
        libredev_common::Error::from_source("mark workspace started", Box::new(error))
    })?;
    if let Some(row) = row {
        crate::realtime::wake::workspace_in_tx(
            tx,
            row.get("owner_id"),
            &crate::realtime::wake::workspace_status(workspace_id),
        )
        .await?;
    }
    Ok(())
}

pub(crate) async fn mark_workspace_deleting_tx(
    tx: &mut Transaction<'_, Postgres>,
    workspace_id: Uuid,
) -> Result<(), libredev_common::Error> {
    // First stamp wins: a DELETE request sets the schedule time, and the
    // scheduler's autodelete must not clobber the scheduled value it is
    // acting on (idempotent across repeat ticks and API-then-sweep races).
    let row = sqlx::query(
        "UPDATE workspaces
         SET deleting_at = COALESCE(deleting_at, now()), updated_at = now()
         WHERE id = $1
         RETURNING owner_id",
    )
    .bind(workspace_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|error| {
        libredev_common::Error::from_source("mark workspace deleting", Box::new(error))
    })?;
    if let Some(row) = row {
        crate::realtime::wake::workspace_in_tx(
            tx,
            row.get("owner_id"),
            &crate::realtime::wake::workspace_status(workspace_id),
        )
        .await?;
    }
    Ok(())
}

/// Soft-deletes the workspace, its agents, and clears per-build secret values
/// (spec 01 workspaces domain: secret values are cleared at end of life).
pub(crate) async fn soft_delete_workspace_tx(
    tx: &mut Transaction<'_, Postgres>,
    workspace_id: Uuid,
) -> Result<(), libredev_common::Error> {
    sqlx::query(
        "UPDATE workspace_agents
         SET deleted_at = now(), updated_at = now()
         WHERE resource_id IN (
             SELECT id FROM workspace_resources
             WHERE job_id IN (SELECT job_id FROM workspace_builds WHERE workspace_id = $1)
         ) AND deleted_at IS NULL",
    )
    .bind(workspace_id)
    .execute(&mut **tx)
    .await
    .map_err(|error| libredev_common::Error::from_source("delete agents", Box::new(error)))?;
    sqlx::query(
        "UPDATE workspace_secrets
         SET value = NULL, cleared_at = now()
         WHERE workspace_id = $1 AND value IS NOT NULL",
    )
    .bind(workspace_id)
    .execute(&mut **tx)
    .await
    .map_err(|error| {
        libredev_common::Error::from_source("clear workspace secrets", Box::new(error))
    })?;
    let row = sqlx::query(
        "UPDATE workspaces
         SET deleted_at = now(), deleting_at = COALESCE(deleting_at, now()), updated_at = now()
         WHERE id = $1 AND deleted_at IS NULL
         RETURNING owner_id",
    )
    .bind(workspace_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|error| {
        libredev_common::Error::from_source("soft delete workspace", Box::new(error))
    })?;
    if let Some(row) = row {
        crate::realtime::wake::workspace_in_tx(
            tx,
            row.get("owner_id"),
            &crate::realtime::wake::workspace_status(workspace_id),
        )
        .await?;
    }
    Ok(())
}

/// Decode the state committed by a build, whether its resource projection has
/// run yet or not. The projected column is authoritative once present; the
/// terminal payload is the durable source during the completion/projection
/// gap (and when a projection transaction rolls back).
fn build_pin_state(row: &PgRow) -> Result<Option<Vec<u8>>, libredev_common::Error> {
    let projected: Option<Vec<u8>> = row
        .try_get("provisioner_state")
        .map_err(|error| db_err("decode build pin state", error))?;
    if let Some(state) = projected.filter(|bytes| !bytes.is_empty()) {
        return Ok(Some(state));
    }

    let completed_at: Option<DateTime<Utc>> = row
        .try_get("completed_at")
        .map_err(|error| db_err("decode build pin completion", error))?;
    if completed_at.is_none() {
        return Ok(None);
    }
    let payload: Vec<u8> = row
        .try_get("terminal_payload")
        .map_err(|error| db_err("decode build pin terminal payload", error))?;
    if payload.is_empty() {
        return Ok(None);
    }
    let error: String = row
        .try_get("error")
        .map_err(|error| db_err("decode build pin error", error))?;
    let state = if error.is_empty() {
        // Completed payloads are different from failed ones here: the
        // projector treats a completed decode failure as a projection error,
        // so silently substituting an older baseline would hide that error.
        pb::CompletedJob::decode(payload.as_slice())
            .map_err(|error| {
                libredev_common::Error::internal(format!(
                    "cannot decode completed build pin payload: {error}"
                ))
            })?
            .r#type
            .and_then(|kind| match kind {
                pb::completed_job::Type::WorkspaceBuild(build) => Some(build.state),
                _ => None,
            })
    } else {
        // Match the projector's FailedJob path: an undecodable failed payload
        // carries no usable partial state and must not permanently block a
        // retry or hide an older valid baseline.
        pb::FailedJob::decode(payload.as_slice())
            .ok()
            .and_then(|job| job.r#type)
            .map(|kind| match kind {
                pb::failed_job::Type::WorkspaceBuild(build) => build.state,
            })
    };
    Ok(state.filter(|bytes| !bytes.is_empty()))
}

/// Latest provisioner state plus the version it was built from, used to pin
/// follow-up builds to the workspace's current version.
///
/// The version pins to the newest build; the STATE pins to the newest build
/// that actually committed one. Job completion and resource projection are
/// separate transactions, so a completed build can have a durable terminal
/// payload while its `provisioner_state` column is still NULL. Reading only
/// that column would mistake the completion/projection gap for a build that
/// committed nothing and incorrectly resurrect an older baseline.
pub(crate) async fn latest_build_pin(
    tx: &mut Transaction<'_, Postgres>,
    workspace_id: Uuid,
) -> Result<Option<(Uuid, Vec<u8>)>, libredev_common::Error> {
    let row = sqlx::query(
        "SELECT b.template_version_id, b.build_number, b.provisioner_state,
                j.completed_at,
                COALESCE(j.terminal_payload, '') AS terminal_payload,
                COALESCE(j.error, '') AS error
         FROM workspace_builds b
         LEFT JOIN provisioner_jobs j ON j.id = b.job_id
         WHERE b.workspace_id = $1
         ORDER BY b.build_number DESC LIMIT 1",
    )
    .bind(workspace_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|error| libredev_common::Error::from_source("fetch build pin", Box::new(error)))?;
    let Some(row) = row else { return Ok(None) };
    let version_id = row
        .try_get("template_version_id")
        .map_err(|error| db_err("decode build pin", error))?;
    let build_number: i32 = row
        .try_get("build_number")
        .map_err(|error| db_err("decode build pin number", error))?;
    if let Some(state) = build_pin_state(&row)? {
        return Ok(Some((version_id, state)));
    }

    // The newest build is still running or genuinely committed no state
    // (for example, an init/plan failure). Walk backward through both
    // projected state and terminal payloads; a real empty Terraform state
    // document is nonempty and therefore remains a valid committed baseline.
    // Keyset batches bound memory without loading a long workspace history.
    let mut before_build_number = build_number;
    loop {
        let rows = sqlx::query(
            "SELECT b.build_number, b.provisioner_state, j.completed_at,
                    COALESCE(j.terminal_payload, '') AS terminal_payload,
                    COALESCE(j.error, '') AS error
             FROM workspace_builds b
             LEFT JOIN provisioner_jobs j ON j.id = b.job_id
             WHERE b.workspace_id = $1 AND b.build_number < $2
             ORDER BY b.build_number DESC
             LIMIT 32",
        )
        .bind(workspace_id)
        .bind(before_build_number)
        .fetch_all(&mut **tx)
        .await
        .map_err(|error| {
            libredev_common::Error::from_source("fetch build state fallback", Box::new(error))
        })?;
        let Some(last) = rows.last() else {
            break;
        };
        for row in &rows {
            if let Some(state) = build_pin_state(row)? {
                return Ok(Some((version_id, state)));
            }
        }
        before_build_number = last
            .try_get("build_number")
            .map_err(|error| db_err("decode fallback build number", error))?;
    }
    Ok(Some((version_id, Vec::new())))
}
