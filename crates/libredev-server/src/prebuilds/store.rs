//! Storage for pools, members, and the claim transaction's row rewrites.
//!
//! Every reconciler mutation happens inside the sweep transaction on a
//! caller-held [`sqlx::Transaction`]; the claim helpers run inside the claim
//! transaction. Pool CRUD helpers run inside the API handler's transaction so
//! a pool write and its audit row commit together.

use std::collections::BTreeMap;
use std::sync::Arc;

use chrono::{DateTime, Utc};
use serde_json::json;
use sqlx::{PgPool, Postgres, Row, Transaction};
use uuid::Uuid;

use libredev_crypto::envelope::Keyring;
use libredev_types::builds::{BuildReason, Transition};
use libredev_types::templates::BuildParameter;

use crate::audit::event::{AuditAction, AuditEvent, AuditResource, AuditResourceType};
use crate::audit::store::SqlAuditStore;
use crate::builds::enqueue::{self, EnqueuedBuild, NewBuild};
use crate::builds::store::build_guard_state;
use crate::quotas::enforce::{enforce_start_tx, stamp_reservation_tx};
use crate::workspaces::store::{
    latest_build_pin, lock_workspace_for_update, mark_workspace_deleting_tx,
};

use super::{PREBUILDS_SYSTEM_USER_ID, PREBUILDS_SYSTEM_USERNAME};

/// Maps storage failures into the crate error with a context string.
pub(crate) fn db_err(context: &'static str, error: sqlx::Error) -> libredev_common::Error {
    libredev_common::Error::from_source(context, Box::new(error))
}

// ---------------------------------------------------------------------------
// Pool rows
// ---------------------------------------------------------------------------

/// A pool plus everything the reconciler needs to decide for it in one read:
/// its desired/schedule/failure state, its preset (name, owning version,
/// member TTL), and its template (provisioner, active version, and whether
/// that version's import job finished).
#[derive(Debug, Clone, sqlx::FromRow)]
pub(crate) struct PoolTarget {
    pub id: Uuid,
    pub organization_id: Uuid,
    pub template_id: Uuid,
    pub preset_id: Uuid,
    pub min_ready: i32,
    pub max_ready: i32,
    pub schedule_cron: String,
    pub schedule_timezone: String,
    pub status: String,
    pub failure_count: i32,
    pub last_failure_at: Option<DateTime<Utc>>,
    /// Pool row's last write (admin update or reconciler state flip); feeds
    /// the gauge snapshot's last-updated projection.
    pub updated_at: DateTime<Utc>,
    pub preset_name: String,
    pub preset_version_id: Uuid,
    /// `template_presets.invalidate_after_ms`; 0 means members never expire.
    pub invalidate_after_ms: i64,
    /// `template_presets.invalidated_at`; members created before this stamp
    /// drain on the next sweep (`None` = never invalidated).
    pub preset_invalidated_at: Option<DateTime<Utc>>,
    pub template_name: String,
    pub provisioner: String,
    pub active_version_id: Option<Uuid>,
    /// Import job of the active version finished cleanly; `None` when the
    /// template has no active version at all.
    pub active_version_ready: Option<bool>,
}

/// Live pool row for one member row plus the preset name (admin views).
#[derive(Debug, Clone, sqlx::FromRow)]
pub(crate) struct PoolRecord {
    pub id: Uuid,
    pub organization_id: Uuid,
    pub template_id: Uuid,
    pub preset_id: Uuid,
    pub min_ready: i32,
    pub max_ready: i32,
    pub schedule_cron: String,
    pub schedule_timezone: String,
    pub status: String,
    pub failure_count: i32,
    pub last_failure_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub preset_name: String,
}

const POOL_SELECT_COLUMNS: &str = "
    pp.id, pp.organization_id, pp.template_id, pp.preset_id,
    pp.min_ready, pp.max_ready, pp.schedule_cron, pp.schedule_timezone,
    pp.status, pp.failure_count, pp.last_failure_at,
    pp.created_at, pp.updated_at,
    tp.name AS preset_name";

/// All live pools with reconciler inputs, ordered by id for a stable sweep.
pub(crate) async fn list_pool_targets(
    pool: &PgPool,
) -> Result<Vec<PoolTarget>, libredev_common::Error> {
    sqlx::query_as::<_, PoolTarget>(
        "SELECT pp.id, pp.organization_id, pp.template_id, pp.preset_id,
                pp.min_ready, pp.max_ready, pp.schedule_cron, pp.schedule_timezone,
                pp.status, pp.failure_count, pp.last_failure_at, pp.updated_at,
                tp.name AS preset_name, tp.template_version_id AS preset_version_id,
                tp.invalidate_after_ms, tp.invalidated_at AS preset_invalidated_at,
                t.name AS template_name, t.provisioner::text AS provisioner,
                t.active_version_id,
                gate.completed AS active_version_ready
         FROM prebuild_pools pp
         JOIN template_presets tp ON tp.id = pp.preset_id
         JOIN templates t ON t.id = pp.template_id AND t.deleted_at IS NULL
         LEFT JOIN LATERAL (
             SELECT (j.completed_at IS NOT NULL AND j.canceled_at IS NULL
                     AND j.error = '') AS completed
             FROM provisioner_jobs j
             WHERE j.id = (SELECT tv.import_job_id
                           FROM template_versions tv
                           WHERE tv.id = t.active_version_id)
         ) gate ON TRUE
         WHERE pp.deleted_at IS NULL
         ORDER BY pp.id",
    )
    .fetch_all(pool)
    .await
    .map_err(|error| db_err("list prebuild pools", error))
}

/// Pools of one template with preset names, for the admin list/status views.
pub(crate) async fn list_pools_for_template(
    pool: &PgPool,
    template_id: Uuid,
) -> Result<Vec<PoolRecord>, libredev_common::Error> {
    let sql = format!(
        "SELECT {POOL_SELECT_COLUMNS}
         FROM prebuild_pools pp
         JOIN template_presets tp ON tp.id = pp.preset_id
         WHERE pp.template_id = $1 AND pp.deleted_at IS NULL
         ORDER BY tp.name, pp.id"
    );
    sqlx::query_as::<_, PoolRecord>(sqlx::AssertSqlSafe(sql))
        .bind(template_id)
        .fetch_all(pool)
        .await
        .map_err(|error| db_err("list pools for template", error))
}

pub(crate) async fn get_pool_by_id(
    pool: &PgPool,
    pool_id: Uuid,
) -> Result<Option<PoolRecord>, libredev_common::Error> {
    let sql = format!(
        "SELECT {POOL_SELECT_COLUMNS}
         FROM prebuild_pools pp
         JOIN template_presets tp ON tp.id = pp.preset_id
         WHERE pp.id = $1 AND pp.deleted_at IS NULL"
    );
    sqlx::query_as::<_, PoolRecord>(sqlx::AssertSqlSafe(sql))
        .bind(pool_id)
        .fetch_optional(pool)
        .await
        .map_err(|error| db_err("load prebuild pool", error))
}

/// Everything a pool route needs about the target template: identity for the
/// scoped template authorizer (owner + ACL columns feed the resource, the
/// creator floor mirrors `templates::lifecycle::authorize_template`), plus
/// the active-version fact pool writes check. Deliberately no lifecycle
/// fields: deprecation refuses workspace create/claim (which load the full
/// row), never pool administration — pools stay operable on a deprecated
/// template so admins can always size them down.
#[derive(Debug, Clone, sqlx::FromRow)]
pub(crate) struct TemplateTarget {
    pub id: Uuid,
    pub organization_id: Uuid,
    pub active_version_id: Option<Uuid>,
    pub created_by: Uuid,
    pub user_acl: serde_json::Value,
    pub group_acl: serde_json::Value,
}

pub(crate) async fn load_template(
    pool: &PgPool,
    template_id: Uuid,
) -> Result<Option<TemplateTarget>, libredev_common::Error> {
    sqlx::query_as::<_, TemplateTarget>(
        "SELECT id, organization_id, active_version_id, created_by,
                user_acl, group_acl
         FROM templates WHERE id = $1 AND deleted_at IS NULL",
    )
    .bind(template_id)
    .fetch_optional(pool)
    .await
    .map_err(|error| db_err("load template for pool route", error))
}

/// Ids of the active version's presets. Pool writes may only target these
/// (the reconciler's build target is the active version); claim matching
/// reads parameter shapes per chosen preset through [`preset_parameters`].
pub(crate) async fn active_version_presets(
    pool: &PgPool,
    active_version_id: Uuid,
) -> Result<Vec<Uuid>, libredev_common::Error> {
    sqlx::query_scalar(
        "SELECT id FROM template_presets
         WHERE template_version_id = $1 ORDER BY name, id",
    )
    .bind(active_version_id)
    .fetch_all(pool)
    .await
    .map_err(|error| db_err("load active version presets", error))
}

/// Declared parameter defaults of one preset, ordered for stable output.
pub(crate) async fn preset_parameters(
    pool: &PgPool,
    preset_id: Uuid,
) -> Result<Vec<(String, String)>, libredev_common::Error> {
    let rows = sqlx::query(
        "SELECT name, value FROM template_preset_parameters
         WHERE preset_id = $1 ORDER BY name, id",
    )
    .bind(preset_id)
    .fetch_all(pool)
    .await
    .map_err(|error| db_err("load preset parameters", error))?;
    rows.iter()
        .map(|row| Ok((row.try_get("name")?, row.try_get("value")?)))
        .collect::<Result<Vec<_>, sqlx::Error>>()
        .map_err(|error| db_err("decode preset parameters", error))
}

/// One preset of a template version in enumeration shape: the columns the
/// public DTO needs plus its declared parameters, for
/// `GET /templates/{id}/presets`. Presets are create-once rows (no update
/// verb exists), so the record carries only `created_at`.
#[derive(Debug, Clone)]
pub(crate) struct PresetRecord {
    pub id: Uuid,
    pub template_version_id: Uuid,
    pub name: String,
    pub description: String,
    pub icon: String,
    pub is_default: bool,
    pub created_at: DateTime<Utc>,
    /// `(name, value)` per `template_preset_parameters`, ordered by name.
    pub parameters: Vec<(String, String)>,
}

/// Presets of one version with their parameters, ordered by name (then id,
/// though `UNIQUE (template_version_id, name)` makes the name total). Backs
/// both preset enumeration routes: the user-facing enumeration on the
/// template's active version and the version-scoped enumeration.
pub(crate) async fn list_presets_for_version(
    pool: &PgPool,
    version_id: Uuid,
) -> Result<Vec<PresetRecord>, libredev_common::Error> {
    let rows = sqlx::query(
        "SELECT id, template_version_id, name, description, icon, is_default, created_at
         FROM template_presets
         WHERE template_version_id = $1
         ORDER BY name, id",
    )
    .bind(version_id)
    .fetch_all(pool)
    .await
    .map_err(|error| db_err("list version presets", error))?;
    let mut presets = Vec::with_capacity(rows.len());
    for row in rows {
        let preset_id: Uuid = row
            .try_get("id")
            .map_err(|error| db_err("decode version preset", error))?;
        presets.push(PresetRecord {
            id: preset_id,
            template_version_id: row
                .try_get("template_version_id")
                .map_err(|error| db_err("decode version preset", error))?,
            name: row
                .try_get("name")
                .map_err(|error| db_err("decode version preset", error))?,
            description: row
                .try_get("description")
                .map_err(|error| db_err("decode version preset", error))?,
            icon: row
                .try_get("icon")
                .map_err(|error| db_err("decode version preset", error))?,
            is_default: row
                .try_get("is_default")
                .map_err(|error| db_err("decode version preset", error))?,
            created_at: row
                .try_get("created_at")
                .map_err(|error| db_err("decode version preset", error))?,
            parameters: preset_parameters(pool, preset_id).await?,
        });
    }
    Ok(presets)
}

/// Proof that `version_id` is a version of `template_id`, for the
/// version-scoped preset enumeration route. The pair is the key: a foreign
/// version under a readable template is indistinguishable from an unknown
/// one (both answers are the route's `404`), so the lookup never discloses
/// which template owns the version. `template_versions` rows are immutable
/// and never soft-deleted, so no lifecycle filter applies here; import
/// state belongs to create preflights, not preset reads.
pub(crate) async fn version_belongs_to_template(
    pool: &PgPool,
    version_id: Uuid,
    template_id: Uuid,
) -> Result<bool, libredev_common::Error> {
    sqlx::query_scalar("SELECT id FROM template_versions WHERE id = $1 AND template_id = $2")
        .bind(version_id)
        .bind(template_id)
        .fetch_optional(pool)
        .await
        .map(|row| row.is_some())
        .map_err(|error| db_err("check version template binding", error))
}

/// Find the preset with `name` on `version_id`, if any (the reconciler's
/// version-follow step).
pub(crate) async fn find_version_preset(
    pool: &PgPool,
    version_id: Uuid,
    name: &str,
) -> Result<Option<Uuid>, libredev_common::Error> {
    sqlx::query_scalar(
        "SELECT id FROM template_presets WHERE template_version_id = $1 AND name = $2",
    )
    .bind(version_id)
    .bind(name)
    .fetch_optional(pool)
    .await
    .map_err(|error| db_err("find version preset", error))
}

/// Insert-or-update the pool row for `(template_id, preset_id)`. An admin
/// write always re-arms the pool: backoff counters and derived health clear,
/// which is the only exit from `hard_limited`.
#[allow(
    clippy::too_many_arguments,
    reason = "one positional INSERT mirrors the table"
)]
pub(crate) async fn upsert_pool_tx(
    tx: &mut Transaction<'_, Postgres>,
    id: Uuid,
    organization_id: Uuid,
    template_id: Uuid,
    preset_id: Uuid,
    min_ready: i32,
    max_ready: i32,
    schedule_cron: &str,
    schedule_timezone: &str,
) -> Result<PoolRecord, libredev_common::Error> {
    let persisted_id: Uuid = sqlx::query_scalar(
        "INSERT INTO prebuild_pools
             (id, organization_id, template_id, preset_id, min_ready, max_ready,
              schedule_cron, schedule_timezone)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
         ON CONFLICT (template_id, preset_id) WHERE deleted_at IS NULL DO UPDATE
             SET min_ready = EXCLUDED.min_ready,
                 max_ready = EXCLUDED.max_ready,
                 schedule_cron = EXCLUDED.schedule_cron,
                 schedule_timezone = EXCLUDED.schedule_timezone,
                 status = 'healthy',
                 failure_count = 0,
                 last_failure_at = NULL,
                 last_failure_build_id = NULL,
                 updated_at = now()
         WHERE prebuild_pools.deleted_at IS NULL
         RETURNING id",
    )
    .bind(id)
    .bind(organization_id)
    .bind(template_id)
    .bind(preset_id)
    .bind(min_ready)
    .bind(max_ready)
    .bind(schedule_cron)
    .bind(schedule_timezone)
    .fetch_one(&mut **tx)
    .await
    .map_err(|error| db_err("upsert prebuild pool", error))?;
    // A conflict keeps the EXISTING row's id; read back that id, never the
    // freshly minted one, or a re-arm write looks like a vanished pool.
    let record = sqlx::query_as::<_, PoolRecord>(sqlx::AssertSqlSafe(format!(
        "SELECT {POOL_SELECT_COLUMNS}
         FROM prebuild_pools pp
         JOIN template_presets tp ON tp.id = pp.preset_id
         WHERE pp.id = $1"
    )))
    .bind(persisted_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|error| db_err("reload prebuild pool", error))?
    .ok_or_else(|| libredev_common::Error::internal("Pool row vanished inside its write."))?;
    Ok(record)
}

pub(crate) async fn soft_delete_pool_tx(
    tx: &mut Transaction<'_, Postgres>,
    pool_id: Uuid,
) -> Result<(), libredev_common::Error> {
    sqlx::query("UPDATE prebuild_pools SET deleted_at = now(), updated_at = now() WHERE id = $1")
        .bind(pool_id)
        .execute(&mut **tx)
        .await
        .map_err(|error| db_err("delete prebuild pool", error))?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Deployment reconciliation control (durable)
// ---------------------------------------------------------------------------

/// `settings` KV key holding the global reconciliation pause ("true"/"false").
/// The sweep refuses its pool pass while set, so an operator can freeze the
/// warm fleet during a storage outage or fleet maintenance without stopping
/// the control plane or touching individual pools.
pub const RECONCILIATION_PAUSE_KEY: &str = "prebuilds.reconciliation_paused";

/// Current global pause state. A missing key is "not paused" (fresh
/// deployments answer before any write).
///
/// A malformed stored value fails closed (paused): a control-plane read that
/// cannot decide must not resume fleet-wide builds.
pub(crate) async fn reconciliation_paused(pool: &PgPool) -> Result<bool, libredev_common::Error> {
    let raw: Option<String> = sqlx::query_scalar("SELECT value FROM settings WHERE key = $1")
        .bind(RECONCILIATION_PAUSE_KEY)
        .fetch_optional(pool)
        .await
        .map_err(|error| db_err("load prebuild reconciliation pause", error))?;
    match raw.as_deref() {
        None | Some("false") => Ok(false),
        Some("true") => Ok(true),
        Some(other) => {
            tracing::warn!(
                value = %other,
                "unrecognized prebuilds.reconciliation_paused value; treating reconciliation as paused"
            );
            Ok(true)
        }
    }
}

/// Persist the global pause state inside the caller's transaction (the
/// toggle's audit row commits with it).
pub(crate) async fn set_reconciliation_paused_tx(
    tx: &mut Transaction<'_, Postgres>,
    paused: bool,
) -> Result<(), libredev_common::Error> {
    sqlx::query(
        "INSERT INTO settings (key, value, updated_at)
         VALUES ($1, $2, now())
         ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now()",
    )
    .bind(RECONCILIATION_PAUSE_KEY)
    .bind(if paused { "true" } else { "false" })
    .execute(&mut **tx)
    .await
    .map(|_| ())
    .map_err(|error| db_err("store prebuild reconciliation pause", error))
}

/// Resolve a real [`PoolTarget`] for pool-deletion member teardown: the
/// delete builds need the template's display name and provisioner, and the
/// preset's version is the fallback pin for members whose builds vanished.
pub(crate) async fn pool_delete_target_tx(
    tx: &mut Transaction<'_, Postgres>,
    record: &PoolRecord,
) -> Result<PoolTarget, libredev_common::Error> {
    let template: (String, String) = sqlx::query_as(
        "SELECT name, provisioner::text AS provisioner FROM templates WHERE id = $1",
    )
    .bind(record.template_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|error| db_err("load pool template for delete", error))?
    .ok_or_else(libredev_common::Error::not_found)?;
    let preset_version_id: Option<Uuid> =
        sqlx::query_scalar("SELECT template_version_id FROM template_presets WHERE id = $1")
            .bind(record.preset_id)
            .fetch_optional(&mut **tx)
            .await
            .map_err(|error| db_err("load pool preset version for delete", error))?;
    Ok(PoolTarget {
        id: record.id,
        organization_id: record.organization_id,
        template_id: record.template_id,
        preset_id: record.preset_id,
        min_ready: 0,
        max_ready: 0,
        schedule_cron: String::new(),
        schedule_timezone: record.schedule_timezone.clone(),
        status: record.status.clone(),
        failure_count: record.failure_count,
        last_failure_at: record.last_failure_at,
        updated_at: record.updated_at,
        preset_name: record.preset_name.clone(),
        preset_version_id: preset_version_id.unwrap_or_else(Uuid::nil),
        invalidate_after_ms: 0,
        preset_invalidated_at: None,
        template_name: template.0,
        provisioner: template.1,
        active_version_id: None,
        active_version_ready: None,
    })
}

// ---------------------------------------------------------------------------
// Reconciler state writes
// ---------------------------------------------------------------------------

/// Deployment-wide per-tick singleton: a peer replica mid-sweep makes this
/// tick a no-op (spec 21 advisory-lock conventions, same helper shape the
/// scheduler uses per workspace).
pub(crate) async fn try_sweep_lock(
    tx: &mut Transaction<'_, Postgres>,
    key: i64,
) -> Result<bool, libredev_common::Error> {
    sqlx::query_scalar("SELECT pg_try_advisory_xact_lock($1)")
        .bind(key)
        .fetch_one(&mut **tx)
        .await
        .map_err(|error| db_err("take prebuild sweep lock", error))
}

/// Count `failed_build_id` against the pool once, linearly re-arming the
/// backoff and flipping to `hard_limited` at the limit. The dedup against
/// `last_failure_build_id` keeps repeated sweeps over the same failed build
/// from compounding the counter.
pub(crate) async fn note_failure_tx(
    tx: &mut Transaction<'_, Postgres>,
    pool_id: Uuid,
    failed_build_id: Uuid,
    hard_limit: i32,
) -> Result<String, libredev_common::Error> {
    let status: String = sqlx::query_scalar(
        "UPDATE prebuild_pools
            SET failure_count = CASE
                    WHEN last_failure_build_id IS DISTINCT FROM $2
                    THEN failure_count + 1 ELSE failure_count END,
                status = CASE
                    WHEN last_failure_build_id IS DISTINCT FROM $2 THEN
                        CASE WHEN failure_count + 1 >= $3
                             THEN 'hard_limited' ELSE 'backoff' END
                    ELSE status END,
                last_failure_at = now(),
                last_failure_build_id = $2,
                updated_at = now()
          WHERE id = $1
          RETURNING status",
    )
    .bind(pool_id)
    .bind(failed_build_id)
    .bind(hard_limit)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|error| db_err("record pool build failure", error))?
    .ok_or_else(|| db_err("record pool build failure", sqlx::Error::RowNotFound))?;
    Ok(status)
}

/// Clear the backoff window (status `healthy`, counter 0) once a backed-off
/// pool is allowed to create again, or once a validation failure resolved.
pub(crate) async fn rearm_pool_tx(
    tx: &mut Transaction<'_, Postgres>,
    pool_id: Uuid,
) -> Result<(), libredev_common::Error> {
    sqlx::query(
        "UPDATE prebuild_pools
            SET status = 'healthy', failure_count = 0, updated_at = now()
          WHERE id = $1",
    )
    .bind(pool_id)
    .execute(&mut **tx)
    .await
    .map_err(|error| db_err("re-arm prebuild pool", error))?;
    Ok(())
}

pub(crate) async fn set_pool_status_tx(
    tx: &mut Transaction<'_, Postgres>,
    pool_id: Uuid,
    status: &'static str,
) -> Result<(), libredev_common::Error> {
    sqlx::query("UPDATE prebuild_pools SET status = $2, updated_at = now() WHERE id = $1")
        .bind(pool_id)
        .bind(status)
        .execute(&mut **tx)
        .await
        .map_err(|error| db_err("set prebuild pool status", error))?;
    Ok(())
}

/// Re-point a pool at a same-named preset of the new active version (the
/// version-follow step). Failure state clears: this is an automatic write
/// driven by an author publishing a matching preset, not a retry of failed
/// traffic.
pub(crate) async fn retarget_pool_preset_tx(
    tx: &mut Transaction<'_, Postgres>,
    pool_id: Uuid,
    preset_id: Uuid,
) -> Result<(), libredev_common::Error> {
    sqlx::query(
        "UPDATE prebuild_pools
            SET preset_id = $2, status = 'healthy', failure_count = 0,
                last_failure_at = NULL, last_failure_build_id = NULL,
                updated_at = now()
          WHERE id = $1",
    )
    .bind(pool_id)
    .bind(preset_id)
    .execute(&mut **tx)
    .await
    .map_err(|error| db_err("retarget prebuild pool preset", error))?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Member rows
// ---------------------------------------------------------------------------

/// One pool member with the live-workspace and latest-build facts the
/// reconciler acts on. Rows whose workspace is soft-deleted are omitted: the
/// member is effectively gone and pruned with the pool.
#[derive(Debug, Clone, sqlx::FromRow)]
pub(crate) struct MemberRow {
    pub member_id: Uuid,
    pub workspace_id: Uuid,
    /// `building | ready | claimed | discarded`.
    pub state: String,
    /// Member-row creation time, compared against the preset's invalidation
    /// stamp (`None` never matches).
    pub created_at: DateTime<Utc>,
    pub expires_at: Option<DateTime<Utc>>,
    /// Latest build identity/status; `None` for a member whose first build
    /// somehow vanished (treated like a failed create).
    pub build_id: Option<Uuid>,
    /// `succeeded | failed | canceled | running | pending | canceling`.
    pub job_status: Option<String>,
    /// Agents projected from the latest build (`lifecycle_state = ready`
    /// counts toward `agent_ready`).
    pub agent_total: i64,
    pub agent_ready: i64,
}

pub(crate) async fn list_members_tx(
    tx: &mut Transaction<'_, Postgres>,
    pool_id: Uuid,
) -> Result<Vec<MemberRow>, libredev_common::Error> {
    sqlx::query_as::<_, MemberRow>(
        "SELECT pi.id AS member_id, pi.workspace_id, pi.state::text AS state,
                pi.created_at, pi.expires_at,
                lb.build_id, lb.job_status,
                (SELECT COUNT(*) FROM workspace_agents a
                   JOIN workspace_resources r ON r.id = a.resource_id
                  WHERE r.job_id = lb.job_id AND a.deleted_at IS NULL) AS agent_total,
                (SELECT COUNT(*) FROM workspace_agents a
                   JOIN workspace_resources r ON r.id = a.resource_id
                  WHERE r.job_id = lb.job_id AND a.deleted_at IS NULL
                    AND a.lifecycle_state = 'ready') AS agent_ready
         FROM prebuild_instances pi
         JOIN workspaces w ON w.id = pi.workspace_id AND w.deleted_at IS NULL
         LEFT JOIN LATERAL (
             SELECT b.id AS build_id, b.job_id, j.status::text AS job_status,
                    b.template_version_id AS build_version_id
             FROM workspace_builds b
             JOIN provisioner_jobs j ON j.id = b.job_id
             WHERE b.workspace_id = pi.workspace_id
             ORDER BY b.build_number DESC
             LIMIT 1
         ) lb ON TRUE
         WHERE pi.pool_id = $1
         ORDER BY pi.created_at, pi.id",
    )
    .bind(pool_id)
    .fetch_all(&mut **tx)
    .await
    .map_err(|error| db_err("list prebuild members", error))
}

/// Flip a `building` member to `ready` and stamp its TTL expiry window
/// (`invalidate_after_ms = 0` leaves it never-expiring). The `state` guard
/// makes the transition single-winner.
pub(crate) async fn mark_member_ready_tx(
    tx: &mut Transaction<'_, Postgres>,
    member_id: Uuid,
    invalidate_after_ms: i64,
) -> Result<bool, libredev_common::Error> {
    let result = sqlx::query(
        "UPDATE prebuild_instances
            SET state = 'ready',
                expires_at = CASE WHEN $2 > 0
                                  THEN now() + make_interval(secs => $2::double precision / 1000.0)
                                  ELSE NULL END,
                updated_at = now()
          WHERE id = $1 AND state = 'building'",
    )
    .bind(member_id)
    .bind(invalidate_after_ms)
    .execute(&mut **tx)
    .await
    .map_err(|error| db_err("mark prebuild member ready", error))?;
    Ok(result.rows_affected() == 1)
}

/// Retire a member row (`building | ready` -> `discarded`). Claimed rows are
/// the claimer's history and discarded rows are terminal: both are excluded.
pub(crate) async fn discard_member_tx(
    tx: &mut Transaction<'_, Postgres>,
    member_id: Uuid,
) -> Result<(), libredev_common::Error> {
    sqlx::query(
        "UPDATE prebuild_instances
            SET state = 'discarded', expires_at = NULL, updated_at = now()
          WHERE id = $1 AND state IN ('building', 'ready')",
    )
    .bind(member_id)
    .execute(&mut **tx)
    .await
    .map_err(|error| db_err("discard prebuild member", error))?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Member create / delete (reconciler + pool deletion traffic)
// ---------------------------------------------------------------------------

/// A member-workspace name: `prebuild-` plus 8 hex characters from the
/// minted workspace id. Satisfies the `^[a-z][a-z0-9-]{0,63}$` create rule;
/// collision against the owner-scoped unique index is retried by the next
/// tick (probability ~0 for one human-owned namespace).
fn member_workspace_name(workspace_id: Uuid) -> String {
    // Full hex, not a prefix: the leading 64 bits of a v7 UUID are a
    // millisecond timestamp, so a truncated name collides for members
    // created within the same millisecond. Claims rename the workspace,
    // so the long form is only ever pool-internal.
    format!("prebuild-{}", workspace_id.simple())
}

/// Create one pool member: workspace row (`is_prebuild = true`, owned by the
/// prebuilds system user), member row, and the first start build through the
/// shared enqueue path. Credit quota is consulted exactly like a user create
/// and contributes zero through the `is_prebuild` exemption, which is the
/// pool's "creations charge nobody" proof point.
pub(crate) async fn create_member_tx(
    tx: &mut Transaction<'_, Postgres>,
    target: &PoolTarget,
    version_id: Uuid,
    parameters: &[BuildParameter],
    access_url: &str,
    parameter_keyring: Option<Arc<Keyring>>,
) -> Result<EnqueuedBuild, libredev_common::Error> {
    let workspace_id = Uuid::now_v7();
    let name = member_workspace_name(workspace_id);
    let ttl = (target.invalidate_after_ms > 0).then_some(target.invalidate_after_ms);
    sqlx::query(
        "INSERT INTO workspaces
             (id, organization_id, owner_id, template_id, name, preset_id,
              is_prebuild, auto_stop_ttl_ms)
         VALUES ($1, $2, $3, $4, $5, $6, TRUE, $7)",
    )
    .bind(workspace_id)
    .bind(target.organization_id)
    .bind(PREBUILDS_SYSTEM_USER_ID)
    .bind(target.template_id)
    .bind(&name)
    .bind(target.preset_id)
    .bind(ttl)
    .execute(&mut **tx)
    .await
    .map_err(|error| db_err("insert prebuild member workspace", error))?;
    sqlx::query(
        "INSERT INTO prebuild_instances (id, pool_id, workspace_id, state)
         VALUES ($1, $2, $3, 'building')",
    )
    .bind(Uuid::now_v7())
    .bind(target.id)
    .bind(workspace_id)
    .execute(&mut **tx)
    .await
    .map_err(|error| db_err("insert prebuild member row", error))?;
    // Ledger symmetry with user creates: the exemption returns no forecast
    // without touching any policy, so pool creations charge nobody.
    enforce_start_tx(tx, workspace_id, &name).await?;
    let tags = version_job_tags_tx(tx, version_id).await?;
    let enqueued = enqueue::enqueue_build_tx_with_options(
        tx,
        &NewBuild {
            workspace_id,
            workspace_name: &name,
            organization_id: target.organization_id,
            initiator_id: PREBUILDS_SYSTEM_USER_ID,
            initiator_name: PREBUILDS_SYSTEM_USERNAME,
            build_number: 1,
            transition: Transition::Start,
            reason: BuildReason::Initiator,
            template_id: target.template_id,
            template_name: &target.template_name,
            template_version_id: version_id,
            provisioner: &target.provisioner,
            tags,
            prior_state: Vec::new(),
            parameters,
            access_url,
            complete_now: false,
            // Pool members are built by the prebuilds system user: they own
            // no secrets, and their (empty) rows must never carry across the
            // ownership boundary to a claiming user.
            secrets: &[],
            carry_secrets: false,
        },
        parameter_keyring,
        None,
    )
    .await?;
    stamp_reservation_tx(tx, enqueued.build_id, None).await?;
    stamp_automation_job_tx(tx, enqueued.job_id).await?;
    sqlx::query("UPDATE workspace_builds SET preset_id = $2 WHERE id = $1")
        .bind(enqueued.build_id)
        .bind(target.preset_id)
        .execute(&mut **tx)
        .await
        .map_err(|error| db_err("stamp member build preset", error))?;
    Ok(enqueued)
}

/// Delete a member's workspace through the standard delete-build path. An
/// in-flight member job is canceled first (pool deletion and stale-version
/// retirement must not strand the delete behind the active-build guard);
/// member-row retirement is the caller's, after this returns.
pub(crate) async fn delete_member_workspace_tx(
    tx: &mut Transaction<'_, Postgres>,
    target: &PoolTarget,
    workspace_id: Uuid,
    access_url: &str,
    parameter_keyring: Option<Arc<Keyring>>,
) -> Result<(), libredev_common::Error> {
    let workspace = lock_workspace_for_update(tx, workspace_id).await?;
    let Some(workspace) = workspace else {
        return Ok(()); // gone entirely; nothing to delete
    };
    if workspace.deleting_at.is_none() {
        mark_workspace_deleting_tx(tx, workspace_id).await?;
    }
    let (active, latest_number) = build_guard_state(tx, workspace_id).await?;
    if active {
        // Cancel, then fall through: the guard reads completed timestamps,
        // so canceling first keeps the delete enqueue in one transaction.
        sqlx::query(
            "UPDATE provisioner_jobs
                SET canceled_at = now()
              WHERE completed_at IS NULL AND canceled_at IS NULL
                AND id IN (SELECT job_id FROM workspace_builds
                           WHERE workspace_id = $1)",
        )
        .bind(workspace_id)
        .execute(&mut **tx)
        .await
        .map_err(|error| db_err("cancel in-flight member job", error))?;
    }
    let (version_id, prior_state) = latest_build_pin(tx, workspace_id)
        .await?
        .unwrap_or_else(|| (target.preset_version_id, Vec::new()));
    let tags = version_job_tags_tx(tx, version_id).await?;
    let enqueued = enqueue::enqueue_build_tx_with_options(
        tx,
        &NewBuild {
            workspace_id,
            workspace_name: &workspace.name,
            organization_id: workspace.organization_id,
            initiator_id: PREBUILDS_SYSTEM_USER_ID,
            initiator_name: PREBUILDS_SYSTEM_USERNAME,
            build_number: latest_number + 1,
            transition: Transition::Delete,
            reason: BuildReason::Initiator,
            template_id: target.template_id,
            template_name: &target.template_name,
            template_version_id: version_id,
            provisioner: &target.provisioner,
            tags,
            prior_state,
            parameters: &[],
            access_url,
            complete_now: false,
            // Pool eviction delete: pool members hold no user secrets, and
            // the delete's rows (if any) clear with the member workspace.
            secrets: &[],
            carry_secrets: false,
        },
        parameter_keyring,
        None,
    )
    .await?;
    stamp_automation_job_tx(tx, enqueued.job_id).await
}

// ---------------------------------------------------------------------------
// Claim
// ---------------------------------------------------------------------------

/// The member row a claim transaction won, already locked (member and
/// workspace together, so a concurrent pool deletion cannot interleave).
#[derive(Debug, Clone, sqlx::FromRow)]
pub(crate) struct ClaimedMember {
    pub member_id: Uuid,
    pub workspace_id: Uuid,
    pub workspace_name: String,
    pub organization_id: Uuid,
}

/// Oldest-first eligible member for a pool, with `SKIP LOCKED` so two
/// concurrent claims take different members instead of serializing on one
/// row. Eligibility is the reference rule, re-checked here at claim time:
/// latest build is a succeeded start, the member is on the template's active
/// version, its TTL has not lapsed, and it has at least one agent with all
/// agents ready. Lock order note: this statement locks the member and the
/// workspace together; every other path that touches both (pool deletion,
/// reconciler deletes) locks the same pair through this same statement or
/// takes no member lock at all, so claims and deletions cannot deadlock.
pub(crate) async fn claim_eligible_member_tx(
    tx: &mut Transaction<'_, Postgres>,
    pool_id: Uuid,
) -> Result<Option<ClaimedMember>, libredev_common::Error> {
    sqlx::query_as::<_, ClaimedMember>(
        "SELECT pi.id AS member_id, pi.workspace_id,
                w.name AS workspace_name, w.organization_id
         FROM prebuild_instances pi
         JOIN prebuild_pools pp ON pp.id = pi.pool_id AND pp.deleted_at IS NULL
         JOIN workspaces w ON w.id = pi.workspace_id
         JOIN templates t ON t.id = w.template_id AND t.deleted_at IS NULL
         JOIN LATERAL (
             SELECT b.id AS build_id, b.template_version_id AS build_version_id,
                    b.job_id, j.status::text AS job_status,
                    b.transition::text AS transition
             FROM workspace_builds b
             JOIN provisioner_jobs j ON j.id = b.job_id
             WHERE b.workspace_id = pi.workspace_id
             ORDER BY b.build_number DESC
             LIMIT 1
         ) lb ON TRUE
         WHERE pi.pool_id = $1
           AND pi.state = 'ready'
           AND (pi.expires_at IS NULL OR pi.expires_at > now())
           AND w.deleted_at IS NULL
           AND w.deleting_at IS NULL
           AND lb.transition = 'start'
           AND lb.job_status = 'succeeded'
           AND lb.build_version_id = t.active_version_id
           AND EXISTS (
               SELECT 1 FROM workspace_agents a
               JOIN workspace_resources r ON r.id = a.resource_id
               WHERE r.job_id = lb.job_id AND a.deleted_at IS NULL
                 AND a.lifecycle_state = 'ready'
           )
           AND NOT EXISTS (
               SELECT 1 FROM workspace_agents a
               JOIN workspace_resources r ON r.id = a.resource_id
               WHERE r.job_id = lb.job_id AND a.deleted_at IS NULL
                 AND a.lifecycle_state <> 'ready'
           )
         ORDER BY pi.created_at, pi.id
         FOR NO KEY UPDATE OF pi, w SKIP LOCKED
         LIMIT 1",
    )
    .bind(pool_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|error| db_err("select claimable prebuild member", error))
}

/// Rewrite the claimed workspace onto the claiming user. The order relative
/// to [`enforce_start_tx`] is contractual, not incidental: flipping
/// `is_prebuild` false first is what turns the quota exemption into a charge
/// against the claimer inside this same transaction.
pub(crate) async fn reassign_claimed_workspace_tx(
    tx: &mut Transaction<'_, Postgres>,
    workspace_id: Uuid,
    claimer_id: Uuid,
    name: &str,
    preset_id: Uuid,
) -> Result<(), libredev_common::Error> {
    let result = sqlx::query(
        "UPDATE workspaces
            SET owner_id = $2, name = $3, is_prebuild = FALSE,
                is_prebuild_claim = TRUE, preset_id = $4,
                last_used_at = now(), dormant_at = NULL, deleting_at = NULL,
                updated_at = now()
          WHERE id = $1 AND is_prebuild = TRUE AND deleted_at IS NULL",
    )
    .bind(workspace_id)
    .bind(claimer_id)
    .bind(name)
    .bind(preset_id)
    .execute(&mut **tx)
    .await
    .map_err(|error| {
        // Backstop for the pre-check: racing create of the same name by the
        // claimer violates `(owner_id, lower(name))` only when live.
        if error
            .as_database_error()
            .is_some_and(|db| db.code().as_deref() == Some("23505"))
        {
            libredev_common::Error::conflict("A workspace with this name already exists.")
                .with_validation("name", "already taken")
        } else {
            db_err("reassign claimed workspace", error)
        }
    })?;
    if result.rows_affected() != 1 {
        return Err(libredev_common::Error::unavailable(
            "The prebuild member changed while it was being claimed; retry the request.",
        ));
    }
    Ok(())
}

/// Consume the member row (terminal `claimed`, keeping it as the claim audit
/// trail) for the member the caller already locked.
pub(crate) async fn consume_claimed_member_tx(
    tx: &mut Transaction<'_, Postgres>,
    member_id: Uuid,
    claimer_id: Uuid,
) -> Result<(), libredev_common::Error> {
    let result = sqlx::query(
        "UPDATE prebuild_instances
            SET state = 'claimed', claimed_by = $2, claimed_at = now(),
                expires_at = NULL, updated_at = now()
          WHERE id = $1 AND state = 'ready'",
    )
    .bind(member_id)
    .bind(claimer_id)
    .execute(&mut **tx)
    .await
    .map_err(|error| db_err("consume claimed prebuild member", error))?;
    if result.rows_affected() != 1 {
        return Err(libredev_common::Error::unavailable(
            "The prebuild member changed while it was being claimed; retry the request.",
        ));
    }
    Ok(())
}

/// Candidate pool for claim matching: pool identity plus the preset's
/// declared parameters. Only pools of the template's *active* version are
/// candidates (the reference claim path refuses non-active versions; the
/// reconciler converges pools toward the active version anyway).
#[derive(Debug, Clone)]
pub(crate) struct ClaimCandidate {
    pub pool_id: Uuid,
    pub preset_id: Uuid,
    pub preset_name: String,
    pub organization_id: Uuid,
    pub parameters: Vec<(String, String)>,
}

pub(crate) async fn claim_candidates(
    pool: &PgPool,
    template_id: Uuid,
) -> Result<Vec<ClaimCandidate>, libredev_common::Error> {
    let rows = sqlx::query(
        "SELECT pp.id AS pool_id, pp.preset_id, pp.organization_id,
                tp.name AS preset_name
         FROM prebuild_pools pp
         JOIN templates t ON t.id = pp.template_id AND t.deleted_at IS NULL
         JOIN template_presets tp ON tp.id = pp.preset_id
         WHERE pp.deleted_at IS NULL
           AND pp.template_id = $1
           AND tp.template_version_id = t.active_version_id
         ORDER BY pp.id",
    )
    .bind(template_id)
    .fetch_all(pool)
    .await
    .map_err(|error| db_err("load claim candidates", error))?;
    let mut candidates = Vec::with_capacity(rows.len());
    for row in rows {
        let preset_id: Uuid = row
            .try_get("preset_id")
            .map_err(|error| db_err("decode claim candidate", error))?;
        candidates.push(ClaimCandidate {
            pool_id: row
                .try_get("pool_id")
                .map_err(|error| db_err("decode claim candidate", error))?,
            preset_id,
            preset_name: row
                .try_get("preset_name")
                .map_err(|error| db_err("decode claim candidate", error))?,
            organization_id: row
                .try_get("organization_id")
                .map_err(|error| db_err("decode claim candidate", error))?,
            parameters: preset_parameters(pool, preset_id).await?,
        });
    }
    Ok(candidates)
}

/// Name pre-check inside the claim transaction; the unique index remains
/// the authority (the pre-check only produces the friendlier 409).
pub(crate) async fn name_taken_tx(
    tx: &mut Transaction<'_, Postgres>,
    owner_id: Uuid,
    name: &str,
) -> Result<bool, libredev_common::Error> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM workspaces
         WHERE owner_id = $1 AND lower(name) = lower($2) AND deleted_at IS NULL)",
    )
    .bind(owner_id)
    .bind(name)
    .fetch_one(&mut **tx)
    .await
    .map_err(|error| db_err("check workspace name", error))
}

/// Template facts the claim paths need: build identity fields plus the two
/// decisive gate facts (organization for the membership check, deprecation
/// for the refusal). Soft-deleted templates are invisible (404); a
/// soft-deletion mid-claim does not strand an in-flight transaction, but a
/// fresh claim never starts on a deleted template.
#[derive(Debug, Clone, sqlx::FromRow)]
pub(crate) struct ClaimTemplate {
    pub name: String,
    pub provisioner: String,
    pub organization_id: Uuid,
    pub deprecated_reason: String,
}

pub(crate) async fn load_claim_preflight(
    pool: &PgPool,
    template_id: Uuid,
) -> Result<Option<ClaimTemplate>, libredev_common::Error> {
    sqlx::query_as::<_, ClaimTemplate>(
        "SELECT name, provisioner::text AS provisioner, organization_id, deprecated_reason
         FROM templates WHERE id = $1 AND deleted_at IS NULL",
    )
    .bind(template_id)
    .fetch_optional(pool)
    .await
    .map_err(|error| db_err("load claim preflight template", error))
}

pub(crate) async fn claim_template_tx(
    tx: &mut Transaction<'_, Postgres>,
    template_id: Uuid,
) -> Result<ClaimTemplate, libredev_common::Error> {
    sqlx::query_as::<_, ClaimTemplate>(
        "SELECT name, provisioner::text AS provisioner, organization_id, deprecated_reason
         FROM templates WHERE id = $1",
    )
    .bind(template_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|error| db_err("load claim template", error))?
    .ok_or_else(libredev_common::Error::not_found)
}

/// Enqueue the claim's start build: pinned version, prior state, and preset
/// carried forward; initiator is the claiming user (the reference's claim
/// attribution: build #1 stays with `prebuilds`, the claim build belongs to
/// the user forever).
#[allow(
    clippy::too_many_arguments,
    reason = "claim enqueue needs every build-target fact in one transaction"
)]
pub(crate) async fn enqueue_claim_build_tx(
    tx: &mut Transaction<'_, Postgres>,
    claimed: &ClaimedMember,
    template_id: Uuid,
    template_name: &str,
    provisioner: &str,
    preset_id: Uuid,
    claimer_id: Uuid,
    claimer_username: &str,
    parameters: &[BuildParameter],
    variable_values: Option<&BTreeMap<String, String>>,
    secrets: &[libredev_types::builds::WorkspaceSecretInput],
    access_url: &str,
    parameter_keyring: Option<Arc<Keyring>>,
) -> Result<EnqueuedBuild, libredev_common::Error> {
    let (active, latest_number) = build_guard_state(tx, claimed.workspace_id).await?;
    if active {
        // Eligibility proved the latest job succeeded; an active build means
        // something raced us onto this workspace between statements.
        return Err(libredev_common::Error::unavailable(
            "The prebuild member changed while it was being claimed; retry the request.",
        ));
    }
    let (version_id, prior_state) = latest_build_pin(tx, claimed.workspace_id)
        .await?
        .ok_or_else(libredev_common::Error::not_found)?;
    let tags = version_job_tags_tx(tx, version_id).await?;
    // Quota for the claim, in this transaction, *after* the ownership
    // rewrite: see [`super`] for the ordering contract.
    let cost = enforce_start_tx(tx, claimed.workspace_id, &claimed.workspace_name).await?;
    let enqueued = enqueue::enqueue_build_tx_with_options(
        tx,
        &NewBuild {
            workspace_id: claimed.workspace_id,
            workspace_name: &claimed.workspace_name,
            organization_id: claimed.organization_id,
            initiator_id: claimer_id,
            initiator_name: claimer_username,
            build_number: latest_number + 1,
            transition: Transition::Start,
            reason: BuildReason::Initiator,
            template_id,
            template_name,
            template_version_id: version_id,
            provisioner,
            tags,
            prior_state,
            parameters,
            access_url,
            complete_now: false,
            // The claim build applies the claimer's secret inputs (empty on
            // the current claim endpoint) and never carries the pool
            // member's history across the ownership boundary.
            secrets,
            carry_secrets: false,
        },
        parameter_keyring,
        variable_values,
    )
    .await?;
    stamp_reservation_tx(tx, enqueued.build_id, cost).await?;
    sqlx::query("UPDATE workspace_builds SET preset_id = $2 WHERE id = $1")
        .bind(enqueued.build_id)
        .bind(preset_id)
        .execute(&mut **tx)
        .await
        .map_err(|error| db_err("stamp claim build preset", error))?;
    Ok(enqueued)
}

// ---------------------------------------------------------------------------
// Shared plumbing
// ---------------------------------------------------------------------------

/// Tagset of a version's import job, defaulting to `{}` for build jobs so
/// tagged daemons keep claiming this workspace's builds (mirrors the
/// scheduler's enqueue plumbing).
async fn version_job_tags_tx(
    tx: &mut Transaction<'_, Postgres>,
    version_id: Uuid,
) -> Result<serde_json::Value, libredev_common::Error> {
    let import_job: Option<Uuid> =
        sqlx::query_scalar("SELECT import_job_id FROM template_versions WHERE id = $1")
            .bind(version_id)
            .fetch_optional(&mut **tx)
            .await
            .map_err(|error| db_err("load version import job", error))?;
    let Some(import_job) = import_job else {
        return Ok(json!({}));
    };
    let tags: Option<serde_json::Value> =
        sqlx::query_scalar("SELECT workspace_tags FROM provisioner_jobs WHERE id = $1")
            .bind(import_job)
            .fetch_optional(&mut **tx)
            .await
            .map_err(|error| db_err("load version import job tags", error))?;
    Ok(tags
        .filter(serde_json::Value::is_object)
        .unwrap_or_else(|| json!({})))
}

/// Flip an enqueue-stamped 'human' job to 'automation' (queue fairness), the
/// same post-enqueue correction the scheduler sweep applies. Same
/// transaction, so no claimer ever observes the intermediate row.
async fn stamp_automation_job_tx(
    tx: &mut Transaction<'_, Postgres>,
    job_id: Uuid,
) -> Result<(), libredev_common::Error> {
    sqlx::query("UPDATE provisioner_jobs SET initiator_kind = 'automation' WHERE id = $1")
        .bind(job_id)
        .execute(&mut **tx)
        .await
        .map(|_| ())
        .map_err(|error| db_err("stamp automation initiator", error))
}

/// One pool-scoped audit event (reconciler status flips, pool writes,
/// claims). Pool lifecycle has no dedicated audit resource type yet, so the
/// events carry `Other("prebuild_pool")` with the ids in metadata; a
/// generated `AuditResourceType` row for pools is a bookkeeping handoff.
pub(crate) fn pool_event(
    action: AuditAction,
    pool_id: Uuid,
    organization_id: Uuid,
    description: &str,
    additional: serde_json::Value,
) -> AuditEvent {
    let resource = AuditResource::new(
        AuditResourceType::Other("prebuild_pool".to_owned()),
        pool_id.to_string(),
    )
    .in_organization(organization_id);
    let mut event = AuditEvent::background(action, resource);
    description.clone_into(&mut event.description);
    event.additional_fields = additional;
    event
}

/// Audit event for preset-level prebuild operations (invalidation), shaped
/// like [`pool_event`] but naming the preset as the resource.
pub(crate) fn preset_event(
    action: AuditAction,
    preset_id: Uuid,
    organization_id: Uuid,
    description: &str,
    additional: serde_json::Value,
) -> AuditEvent {
    let resource = AuditResource::new(
        AuditResourceType::Other("prebuild_preset".to_owned()),
        preset_id.to_string(),
    )
    .in_organization(organization_id);
    let mut event = AuditEvent::background(action, resource);
    description.clone_into(&mut event.description);
    event.additional_fields = additional;
    event
}

/// Stamp a preset's durable invalidation (`template_presets.invalidated_at`
/// = now) inside the caller's transaction, so the audit row commits with it.
/// The preset must belong to a version of `template_id`; a preset of another
/// (or deleted) template matches nothing and answers `None` (404 upstream).
/// The next sweep drains members created before the returned stamp.
pub(crate) async fn invalidate_preset_tx(
    tx: &mut Transaction<'_, Postgres>,
    preset_id: Uuid,
    template_id: Uuid,
) -> Result<Option<DateTime<Utc>>, libredev_common::Error> {
    sqlx::query_scalar(
        "UPDATE template_presets tp
            SET invalidated_at = now()
           FROM template_versions tv
          WHERE tp.id = $1
            AND tv.id = tp.template_version_id
            AND tv.template_id = $2
          RETURNING tp.invalidated_at",
    )
    .bind(preset_id)
    .bind(template_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|error| db_err("stamp preset invalidation", error))
}

/// One preset row stamped by a bulk active-version invalidation.
#[derive(Debug, Clone, Copy)]
pub(crate) struct PresetStamp {
    pub preset_id: Uuid,
    pub invalidated_at: DateTime<Utc>,
}

/// Lock the template row for the bulk-invalidation transaction (the same
/// row the templates lane takes when it moves `active_version_id`, so a
/// republish can never slip between this transaction's eligibility read and
/// its stamps). Deliberately taken *before* any preset is stamped: the lock
/// orders concurrent invalidations and version publishes on one resource,
/// and the returned active version is the only version the bulk statement
/// may stamp. `None` on a missing or soft-deleted template (404 upstream).
pub(crate) async fn lock_template_for_invalidation_tx(
    tx: &mut Transaction<'_, Postgres>,
    template_id: Uuid,
) -> Result<Option<TemplateTarget>, libredev_common::Error> {
    sqlx::query_as::<_, TemplateTarget>(
        "SELECT id, organization_id, active_version_id, created_by,
                user_acl, group_acl
         FROM templates WHERE id = $1 AND deleted_at IS NULL FOR UPDATE",
    )
    .bind(template_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|error| db_err("lock template for bulk invalidation", error))
}

/// Stamp every preset of one template version — the active version, as
/// re-checked inside the statement: the `(template, version)` pair is joined
/// per row, so a preset that is not of this template's active version (moved
/// version, soft-deleted template, concurrent republish that already flipped
/// the pointer away from `active_version_id`) matches nothing and is never
/// stamped. The `UPDATE` itself takes the row locks, so concurrent per-preset
/// invalidations serialize against this sweep row-by-row, and every matched
/// row is re-stamped unconditionally: the operation is idempotent, and the
/// level-triggered reconciler turns a re-stamp into at most a no-op drain.
/// Stamps all preset rows with the caller-provided instant so the response
/// can echo one durable stamp even for an empty set; returns the stamped
/// rows ordered by name (then id), mirroring the enumeration routes.
pub(crate) async fn bulk_invalidate_active_version_presets_tx(
    tx: &mut Transaction<'_, Postgres>,
    template_id: Uuid,
    active_version_id: Uuid,
    invalidated_at: DateTime<Utc>,
) -> Result<Vec<PresetStamp>, libredev_common::Error> {
    let rows = sqlx::query(
        "UPDATE template_presets tp
            SET invalidated_at = $3
           FROM template_versions tv
          WHERE tp.template_version_id = tv.id
            AND tv.id = $1
            AND tv.template_id = $2
          RETURNING tp.id, tp.invalidated_at
          ORDER BY tp.name, tp.id",
    )
    .bind(active_version_id)
    .bind(template_id)
    .bind(invalidated_at)
    .fetch_all(&mut **tx)
    .await
    .map_err(|error| db_err("bulk stamp active version preset invalidation", error))?;
    rows.iter()
        .map(|row| {
            Ok(PresetStamp {
                preset_id: row
                    .try_get("id")
                    .map_err(|error| db_err("decode bulk preset stamp", error))?,
                invalidated_at: row
                    .try_get("invalidated_at")
                    .map_err(|error| db_err("decode bulk preset stamp", error))?,
            })
        })
        .collect::<Result<Vec<_>, libredev_common::Error>>()
}

/// Insert one background audit event on the caller's transaction (commits or
/// rolls back with the mutation it describes, like the quota lane).
pub(crate) async fn insert_event_tx(
    tx: &mut Transaction<'_, Postgres>,
    event: &AuditEvent,
) -> Result<(), libredev_common::Error> {
    SqlAuditStore::insert_tx(tx, event)
        .await
        .map_err(|error| db_err("record prebuild audit", error))
}

/// Pool status display counts: live members by state and the last successful
/// member build time, computed over the pool's member rows.
#[derive(Debug, Clone, Default)]
pub(crate) struct PoolCounts {
    pub ready: i64,
    pub building: i64,
    pub claimed_total: i64,
    pub last_success_at: Option<DateTime<Utc>>,
}

pub(crate) async fn pool_counts(
    pool: &PgPool,
    pool_id: Uuid,
) -> Result<PoolCounts, libredev_common::Error> {
    let row = sqlx::query(
        "SELECT
             COUNT(*) FILTER (WHERE pi.state = 'ready') AS ready,
             COUNT(*) FILTER (WHERE pi.state = 'building') AS building,
             COUNT(*) FILTER (WHERE pi.state = 'claimed') AS claimed_total,
             (SELECT MAX(b.updated_at)
                FROM workspace_builds b
                JOIN provisioner_jobs j ON j.id = b.job_id
                JOIN prebuild_instances pi2 ON pi2.workspace_id = b.workspace_id
               WHERE pi2.pool_id = $1
                 AND b.transition = 'start' AND j.status = 'succeeded') AS last_success_at
         FROM prebuild_instances pi
         WHERE pi.pool_id = $1",
    )
    .bind(pool_id)
    .fetch_one(pool)
    .await
    .map_err(|error| db_err("count prebuild pool members", error))?;
    Ok(PoolCounts {
        ready: row
            .try_get("ready")
            .map_err(|error| db_err("decode pool counts", error))?,
        building: row
            .try_get("building")
            .map_err(|error| db_err("decode pool counts", error))?,
        claimed_total: row
            .try_get("claimed_total")
            .map_err(|error| db_err("decode pool counts", error))?,
        last_success_at: row
            .try_get("last_success_at")
            .map_err(|error| db_err("decode pool counts", error))?,
    })
}
