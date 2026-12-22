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
    pub last_used_at: DateTime<Utc>,
    pub next_start_at: Option<DateTime<Utc>>,
    pub dormant_at: Option<DateTime<Utc>>,
    pub deleting_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub is_prebuild: bool,
    pub owner_username: String,
    pub owner_name: String,
    pub owner_avatar_url: String,
    pub template_name: String,
}

#[derive(Debug, Clone)]
pub(crate) struct TemplateRow {
    pub id: Uuid,
    pub organization_id: Uuid,
    pub name: String,
    pub provisioner: String,
    pub active_version_id: Option<Uuid>,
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
    w.autostart_cron, w.auto_stop_ttl_ms, w.last_used_at, w.next_start_at,
    w.dormant_at, w.deleting_at, w.created_at, w.updated_at, w.is_prebuild,
    u.username AS owner_username, u.name AS owner_name,
    u.avatar_url AS owner_avatar_url, t.name AS template_name";

fn workspace_from_row(row: &PgRow) -> Result<WorkspaceRow, sqlx::Error> {
    Ok(WorkspaceRow {
        id: row.try_get("id")?,
        organization_id: row.try_get("organization_id")?,
        owner_id: row.try_get("owner_id")?,
        template_id: row.try_get("template_id")?,
        name: row.try_get("name")?,
        autostart_cron: row.try_get("autostart_cron")?,
        auto_stop_ttl_ms: row.try_get("auto_stop_ttl_ms")?,
        last_used_at: row.try_get("last_used_at")?,
        next_start_at: row.try_get("next_start_at")?,
        dormant_at: row.try_get("dormant_at")?,
        deleting_at: row.try_get("deleting_at")?,
        created_at: row.try_get("created_at")?,
        updated_at: row.try_get("updated_at")?,
        is_prebuild: row.try_get("is_prebuild")?,
        owner_username: row.try_get("owner_username")?,
        owner_name: row.try_get("owner_name")?,
        owner_avatar_url: row.try_get("owner_avatar_url")?,
        template_name: row.try_get("template_name")?,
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

/// One page of the workspace list plus the cursor pointing at its last row.
pub(crate) struct WorkspaceListPage {
    pub workspaces: Vec<WorkspaceRow>,
    pub next_cursor: Option<WorkspaceCursor>,
}

/// Cursor page over one owner's live workspaces in list order
/// (`lower(w.name)`, id tie-break; sharing/ACL visibility is deferred with
/// the spec 05 sharing tables, so `owner_id` stays the visibility scope).
/// `owner_username` and `name` are exact-match narrowings applied inside the
/// scoped query, and `after` is the keyset predicate on the same order.
pub(crate) async fn list_workspaces_page(
    pool: &PgPool,
    owner_id: Uuid,
    owner_username: Option<&str>,
    name: Option<&str>,
    after: Option<WorkspaceCursor>,
    limit: i64,
) -> Result<WorkspaceListPage, libredev_common::Error> {
    use std::fmt::Write as _;

    let mut sql = format!(
        "SELECT {WORKSPACE_COLUMNS}
         FROM workspaces w
         JOIN users u ON u.id = w.owner_id
         JOIN templates t ON t.id = w.template_id
         WHERE w.owner_id = $1 AND w.deleted_at IS NULL"
    );
    let mut index = 2usize;
    if owner_username.is_some() {
        let _ = write!(sql, " AND lower(u.username) = lower(${index})");
        index += 1;
    }
    if name.is_some() {
        let _ = write!(sql, " AND lower(w.name) = lower(${index})");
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

    let mut statement = sqlx::query(sqlx::AssertSqlSafe(sql)).bind(owner_id);
    if let Some(owner_username) = owner_username {
        statement = statement.bind(owner_username.to_owned());
    }
    if let Some(name) = name {
        statement = statement.bind(name.to_owned());
    }
    if let Some(cursor) = &after {
        statement = statement.bind(cursor.name_key.clone()).bind(cursor.id);
    }
    // Fetching one extra row is the has-more probe; it never leaks into the
    // page, and the cursor is the last returned row.
    statement = statement.bind(limit + 1);
    let rows = statement
        .fetch_all(pool)
        .await
        .map_err(|error| db_err("list workspaces page", error))?;

    let take = usize::try_from(limit).unwrap_or(rows.len()).min(rows.len());
    let workspaces = rows
        .iter()
        .take(take)
        .map(workspace_from_row)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| db_err("decode workspaces", error))?;
    let has_more = i64::try_from(rows.len()).unwrap_or(i64::MAX) > limit;
    let next_cursor = has_more
        .then(|| {
            workspaces.last().map(|row| WorkspaceCursor {
                name_key: row.name.to_lowercase(),
                id: row.id,
            })
        })
        .flatten();
    Ok(WorkspaceListPage {
        workspaces,
        next_cursor,
    })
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

fn template_from_row(row: &PgRow) -> Result<TemplateRow, sqlx::Error> {
    Ok(TemplateRow {
        id: row.try_get("id")?,
        organization_id: row.try_get("organization_id")?,
        name: row.try_get("name")?,
        provisioner: row.try_get("provisioner")?,
        active_version_id: row.try_get("active_version_id")?,
    })
}

pub(crate) async fn fetch_template(
    pool: &PgPool,
    template_id: Uuid,
) -> Result<Option<TemplateRow>, libredev_common::Error> {
    let row = sqlx::query(
        "SELECT id, organization_id, name, provisioner::text AS provisioner, active_version_id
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

#[allow(clippy::too_many_arguments)]
pub(crate) async fn insert_workspace_tx(
    tx: &mut Transaction<'_, Postgres>,
    workspace_id: Uuid,
    organization_id: Uuid,
    owner_id: Uuid,
    template_id: Uuid,
    name: &str,
    autostart_cron: Option<&str>,
    auto_stop_ttl_ms: Option<i64>,
    preset_id: Option<Uuid>,
) -> Result<(), libredev_common::Error> {
    sqlx::query(
        "INSERT INTO workspaces (
             id, organization_id, owner_id, template_id, name,
             autostart_cron, auto_stop_ttl_ms, preset_id
         ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
    )
    .bind(workspace_id)
    .bind(organization_id)
    .bind(owner_id)
    .bind(template_id)
    .bind(name)
    .bind(autostart_cron)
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
/// insert (spec 05); every start also bumps `last_used_at`.
pub(crate) async fn mark_workspace_started_tx(
    tx: &mut Transaction<'_, Postgres>,
    workspace_id: Uuid,
) -> Result<(), libredev_common::Error> {
    let row = sqlx::query(
        "UPDATE workspaces
         SET dormant_at = NULL, last_used_at = now(), updated_at = now()
         WHERE id = $1
         RETURNING owner_id",
    )
    .bind(workspace_id)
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
