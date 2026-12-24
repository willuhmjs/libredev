//! Build and provisioner-job queries shared by the build handlers, the
//! workspace views, and the completion projector. The resources fan-out at
//! the bottom serves `GET /builds/{id}` (`resources`) and
//! `GET /builds/{id}/resources`.

use std::collections::HashMap;

use chrono::{DateTime, Utc};
use libredev_proto::provisioner::v1 as pb;
use libredev_types::agents::{
    Agent, AgentConnectionStatus, AgentHealth, AgentLifecycle, AgentMetadataEntry, DisplayApp,
    LogSource, Script, ScriptDependency, ScriptDependencyRequirement,
};
use libredev_types::builds::{BuildReason, Transition, WorkspaceStatus};
use libredev_types::jobs::{JobLog, JobStatus, LogLevel, LogSourceKind};
use libredev_types::resources::{BuildResource, ResourceMetadata};
use libredev_types::workspaces::WorkspaceEvent;
use prost::Message as _;
use serde::Serialize;
use sqlx::postgres::PgRow;
use sqlx::{Postgres, Row, Transaction};
use uuid::Uuid;

use crate::apps::AppRow;

/// Maps storage failures into the crate error with a context string.
fn db_err(context: &'static str, error: sqlx::Error) -> libredev_common::Error {
    libredev_common::Error::from_source(context, Box::new(error))
}

/// One `workspace_builds` row joined with its provisioner job and the display
/// fields the wire DTO needs. Column names are aliased `b_`/`j_` so the same
/// projection serves single-fetch and batch (`= ANY`) queries.
#[derive(Debug, Clone)]
pub(crate) struct BuildRow {
    pub id: Uuid,
    pub workspace_id: Uuid,
    pub workspace_name: String,
    #[allow(dead_code)] // Display/test facts; request authz reloads the parent.
    pub workspace_owner_id: Uuid,
    #[allow(dead_code)] // Display/test facts; request authz reloads the parent.
    pub organization_id: Uuid,
    pub template_version_id: Uuid,
    pub template_version_name: String,
    pub build_number: i32,
    pub transition: String,
    pub reason: String,
    pub initiator_id: Uuid,
    pub daily_cost_credits: Option<i64>,
    pub daily_cost_ms: Option<i32>,
    pub deadline_at: Option<DateTime<Utc>>,
    pub max_deadline_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub job_id: Uuid,
    pub job_status: String,
    pub job_error: String,
    pub job_error_code: String,
    pub job_created_at: DateTime<Utc>,
    pub job_started_at: Option<DateTime<Utc>>,
    pub job_completed_at: Option<DateTime<Utc>>,
    pub job_canceled_at: Option<DateTime<Utc>>,
    /// This build projected at least one external agent (spec: install
    /// credentials surface gate).
    pub has_external_agent: bool,
}

/// Wire view of one build with its embedded job summary. Job display-only
/// fields (queue position, matched workers) are deferred with the spec-16
/// `Build` completion; this embeds the stable subset.
#[derive(Debug, Clone, Serialize)]
pub struct JobView {
    pub id: Uuid,
    pub status: JobStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    pub created_at: DateTime<Utc>,
    pub started_at: Option<DateTime<Utc>>,
    pub completed_at: Option<DateTime<Utc>>,
    pub canceled_at: Option<DateTime<Utc>>,
}

/// Wire view of one workspace build (subset of spec 16 `Build`; matched-
/// provisioners fan-out is a separate endpoint, deferred). `resources` is
/// attached only by `GET /builds/{id}` once the build's resources have been
/// projected (empty lists stay absent, like the other optional fields).
#[derive(Debug, Clone, Serialize)]
pub struct BuildView {
    pub id: Uuid,
    pub workspace_id: Uuid,
    pub workspace_name: String,
    pub template_version_id: Uuid,
    pub template_version_name: String,
    pub build_number: i32,
    pub transition: Transition,
    pub reason: BuildReason,
    pub initiator_id: Uuid,
    pub job: JobView,
    /// Derived pair (transition, job status) per spec 05; never stored.
    pub status: WorkspaceStatus,
    /// Declared generic credits/day; null is unknown, not zero.
    pub daily_cost_credits: Option<i64>,
    /// Deprecated quota-v1 uptime-millisecond value.
    pub daily_cost_ms: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub deadline: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_deadline: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    /// Provisioned resources with embedded agents; absent until the
    /// completion projector has written this build's resource rows.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub resources: Vec<libredev_types::resources::BuildResource>,
    /// This build declared at least one external (physical-machine / VM)
    /// agent. Drives the dashboard's install-credentials affordance.
    pub has_external_agent: bool,
}

pub(crate) fn parse_transition(raw: &str) -> Transition {
    match raw {
        "start" => Transition::Start,
        "stop" => Transition::Stop,
        "delete" => Transition::Delete,
        _ => Transition::Unknown,
    }
}

pub(crate) fn parse_build_reason(raw: &str) -> BuildReason {
    match raw {
        "initiator" => BuildReason::Initiator,
        "autostart" => BuildReason::Autostart,
        "autostop" => BuildReason::Autostop,
        "dormancy" => BuildReason::Dormancy,
        "failed_stop" => BuildReason::FailedStop,
        "autodelete" => BuildReason::Autodelete,
        "dashboard" => BuildReason::Dashboard,
        "cli" => BuildReason::Cli,
        "ssh_connection" => BuildReason::SshConnection,
        "app_connection" => BuildReason::AppConnection,
        _ => BuildReason::Unknown,
    }
}

pub(crate) fn parse_job_status(raw: &str) -> JobStatus {
    match raw {
        "pending" => JobStatus::Pending,
        "running" => JobStatus::Running,
        "canceling" => JobStatus::Canceling,
        "succeeded" => JobStatus::Succeeded,
        "failed" => JobStatus::Failed,
        "canceled" => JobStatus::Canceled,
        _ => JobStatus::Unknown,
    }
}

/// `job_status` is a stored generated column over the timestamps; `Active()`
/// is `pending | running | canceling` (spec 05), which in column terms is
/// exactly "not completed" (`completed_at IS NULL`). See `build_guard_state`.
impl BuildRow {
    pub(crate) fn from_row(row: &PgRow) -> Result<Self, sqlx::Error> {
        Ok(Self {
            id: row.try_get("b_id")?,
            workspace_id: row.try_get("b_workspace_id")?,
            workspace_name: row.try_get("b_workspace_name")?,
            workspace_owner_id: row.try_get("b_workspace_owner_id")?,
            organization_id: row.try_get("b_organization_id")?,
            template_version_id: row.try_get("b_template_version_id")?,
            template_version_name: row.try_get("b_template_version_name")?,
            build_number: row.try_get("b_build_number")?,
            transition: row.try_get("b_transition")?,
            reason: row.try_get("b_reason")?,
            initiator_id: row.try_get("b_initiator_id")?,
            daily_cost_credits: row.try_get("b_daily_cost_credits")?,
            daily_cost_ms: row.try_get("b_daily_cost_ms")?,
            deadline_at: row.try_get("b_deadline_at")?,
            max_deadline_at: row.try_get("b_max_deadline_at")?,
            created_at: row.try_get("b_created_at")?,
            updated_at: row.try_get("b_updated_at")?,
            job_id: row.try_get("j_id")?,
            job_status: row.try_get("j_status")?,
            job_error: row.try_get("j_error")?,
            job_error_code: row.try_get("j_error_code")?,
            job_created_at: row.try_get("j_created_at")?,
            job_started_at: row.try_get("j_started_at")?,
            job_completed_at: row.try_get("j_completed_at")?,
            job_canceled_at: row.try_get("j_canceled_at")?,
            has_external_agent: row.try_get("b_has_external_agent")?,
        })
    }

    pub(crate) fn transition(&self) -> Transition {
        parse_transition(&self.transition)
    }

    pub(crate) fn job_status(&self) -> JobStatus {
        parse_job_status(&self.job_status)
    }

    /// The realtime event for this build (spec 21 section 2.2): a flat
    /// status view; the event cursor is the build id, repeated in the
    /// payload as `build_id` so WS frames and replay agree.
    pub(crate) fn to_event(&self) -> WorkspaceEvent {
        let view = self.to_view();
        WorkspaceEvent {
            workspace_id: self.workspace_id,
            build_id: self.id,
            build_number: self.build_number,
            transition: view.transition,
            reason: view.reason,
            status: view.status,
            job_id: self.job_id,
            job_status: self.job_status(),
            created_at: self.created_at,
            updated_at: self.updated_at,
        }
    }

    /// A terminal job's derived workspace status; non-terminal jobs have no
    /// workspace status of their own (the latest build is what counts).
    pub(crate) fn to_view(&self) -> BuildView {
        let status =
            crate::workspaces::convert_workspace_status(self.job_status(), self.transition());
        BuildView {
            id: self.id,
            workspace_id: self.workspace_id,
            workspace_name: self.workspace_name.clone(),
            template_version_id: self.template_version_id,
            template_version_name: self.template_version_name.clone(),
            build_number: self.build_number,
            transition: self.transition(),
            reason: parse_build_reason(&self.reason),
            initiator_id: self.initiator_id,
            job: JobView {
                id: self.job_id,
                status: self.job_status(),
                error: (!self.job_error.is_empty()).then(|| self.job_error.clone()),
                error_code: (!self.job_error_code.is_empty()).then(|| self.job_error_code.clone()),
                created_at: self.job_created_at,
                started_at: self.job_started_at,
                completed_at: self.job_completed_at,
                canceled_at: self.job_canceled_at,
            },
            status,
            daily_cost_credits: self.daily_cost_credits,
            daily_cost_ms: self.daily_cost_ms,
            deadline: self.deadline_at,
            max_deadline: self.max_deadline_at,
            created_at: self.created_at,
            updated_at: self.updated_at,
            // List views embed the bare build; only `get_build` pays for the
            // per-build resources fan-out.
            resources: Vec::new(),
            has_external_agent: self.has_external_agent,
        }
    }
}

const BUILD_COLUMNS: &str = "
    b.id AS b_id, b.workspace_id AS b_workspace_id,
    w.name AS b_workspace_name, w.owner_id AS b_workspace_owner_id,
    w.organization_id AS b_organization_id,
    b.template_version_id AS b_template_version_id, tv.name AS b_template_version_name,
    b.build_number AS b_build_number, b.transition::text AS b_transition,
    b.reason::text AS b_reason, b.initiator_id AS b_initiator_id,
    b.daily_cost_credits AS b_daily_cost_credits,
    b.daily_cost_ms AS b_daily_cost_ms, b.deadline_at AS b_deadline_at,
    b.max_deadline_at AS b_max_deadline_at, b.created_at AS b_created_at,
    b.updated_at AS b_updated_at,
    b.has_external_agent AS b_has_external_agent,
    j.id AS j_id, j.status::text AS j_status, j.error AS j_error,
    j.error_code AS j_error_code, j.created_at AS j_created_at,
    j.started_at AS j_started_at, j.completed_at AS j_completed_at,
    j.canceled_at AS j_canceled_at";

const BUILD_FROM: &str = "
    FROM workspace_builds b
    JOIN workspaces w ON w.id = b.workspace_id
    JOIN template_versions tv ON tv.id = b.template_version_id
    JOIN provisioner_jobs j ON j.id = b.job_id";

/// One build by id, with display joins. The store retains build history;
/// request handlers separately authorize the current parent workspace.
pub(crate) async fn fetch_build(
    pool: &sqlx::PgPool,
    build_id: Uuid,
) -> Result<Option<BuildRow>, libredev_common::Error> {
    let sql = format!("SELECT {BUILD_COLUMNS} {BUILD_FROM} WHERE b.id = $1");
    let row = sqlx::query(sqlx::AssertSqlSafe(sql))
        .bind(build_id)
        .fetch_optional(pool)
        .await
        .map_err(|error| {
            libredev_common::Error::from_source("fetch workspace build", Box::new(error))
        })?;
    row.as_ref()
        .map(BuildRow::from_row)
        .transpose()
        .map_err(|error| db_err("decode workspace build", error))
}

/// Latest build of one workspace (highest `build_number`).
pub(crate) async fn latest_build_for_workspace(
    pool: &sqlx::PgPool,
    workspace_id: Uuid,
) -> Result<Option<BuildRow>, libredev_common::Error> {
    let sql = format!(
        "SELECT {BUILD_COLUMNS} {BUILD_FROM}
         WHERE b.workspace_id = $1
         ORDER BY b.build_number DESC LIMIT 1"
    );
    let row = sqlx::query(sqlx::AssertSqlSafe(sql))
        .bind(workspace_id)
        .fetch_optional(pool)
        .await
        .map_err(|error| {
            libredev_common::Error::from_source("fetch latest workspace build", Box::new(error))
        })?;
    row.as_ref()
        .map(BuildRow::from_row)
        .transpose()
        .map_err(|error| db_err("decode latest workspace build", error))
}

/// Fleet build-update scan (the deployment-wide fleet stream): every
/// build whose provisioner job was last touched strictly after the
/// keyset position `(after_touch, after_id)`, oldest touch first.
/// `provisioner_jobs.updated_at` moves on every job status transition, so
/// this single ordered scan serves fresh backfill, `Last-Event-ID`
/// resume, and the lost-wake backup poll; the build id tie-breaks equal
/// touches and is the frame cursor. Each row carries its own touch time
/// so the consumer can advance the keyset after delivering it.
pub(crate) async fn fleet_builds_touched_after(
    pool: &sqlx::PgPool,
    after_touch: DateTime<Utc>,
    after_id: Uuid,
    limit: i64,
) -> Result<Vec<(DateTime<Utc>, BuildRow)>, libredev_common::Error> {
    let sql = format!(
        "SELECT {BUILD_COLUMNS}, j.updated_at AS j_touch_at {BUILD_FROM}
         WHERE (j.updated_at, b.id) > ($1, $2)
         ORDER BY j.updated_at ASC, b.id ASC
         LIMIT $3"
    );
    let rows = sqlx::query(sqlx::AssertSqlSafe(sql))
        .bind(after_touch)
        .bind(after_id)
        .bind(limit)
        .fetch_all(pool)
        .await
        .map_err(|error| {
            libredev_common::Error::from_source("fetch fleet builds", Box::new(error))
        })?;
    rows.iter()
        .map(|row| {
            sqlx::Row::try_get::<DateTime<Utc>, _>(row, "j_touch_at")
                .and_then(|touch| BuildRow::from_row(row).map(|build| (touch, build)))
        })
        .collect::<Result<Vec<_>, sqlx::Error>>()
        .map_err(|error| db_err("decode fleet builds", error))
}

/// All builds of one workspace, newest first (list endpoint).
pub(crate) async fn fetch_builds_for_workspace(
    pool: &sqlx::PgPool,
    workspace_id: Uuid,
) -> Result<Vec<BuildRow>, libredev_common::Error> {
    let sql = format!(
        "SELECT {BUILD_COLUMNS} {BUILD_FROM}
         WHERE b.workspace_id = $1
         ORDER BY b.build_number DESC"
    );
    let rows = sqlx::query(sqlx::AssertSqlSafe(sql))
        .bind(workspace_id)
        .fetch_all(pool)
        .await
        .map_err(|error| {
            libredev_common::Error::from_source("fetch workspace builds", Box::new(error))
        })?;
    rows.iter()
        .map(BuildRow::from_row)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| db_err("decode workspace builds", error))
}

/// Latest builds for a batch of workspaces, for list views (avoids N+1).
pub(crate) async fn latest_builds_for_workspaces(
    pool: &sqlx::PgPool,
    workspace_ids: &[Uuid],
) -> Result<Vec<BuildRow>, libredev_common::Error> {
    if workspace_ids.is_empty() {
        return Ok(Vec::new());
    }
    let sql = format!(
        "SELECT * FROM (
           SELECT DISTINCT ON (b.workspace_id) {BUILD_COLUMNS} {BUILD_FROM}
           WHERE b.workspace_id = ANY($1)
           ORDER BY b.workspace_id, b.build_number DESC
         ) latest ORDER BY b_workspace_name"
    );
    let rows = sqlx::query(sqlx::AssertSqlSafe(sql))
        .bind(workspace_ids)
        .fetch_all(pool)
        .await
        .map_err(|error| {
            libredev_common::Error::from_source("fetch latest workspace builds", Box::new(error))
        })?;
    rows.iter()
        .map(BuildRow::from_row)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| db_err("decode latest workspace builds", error))
}

/// Active-build guard and next build number in one round trip (spec 05:
/// `checkRunningBuild` rejects while the previous build's job `Active()`).
pub(crate) async fn build_guard_state(
    tx: &mut Transaction<'_, Postgres>,
    workspace_id: Uuid,
) -> Result<(bool, i32), libredev_common::Error> {
    let row = sqlx::query(
        "SELECT EXISTS (
             SELECT 1 FROM workspace_builds b
             JOIN provisioner_jobs j ON j.id = b.job_id
             WHERE b.workspace_id = $1 AND j.completed_at IS NULL
         ) AS active,
         (SELECT COALESCE(MAX(build_number), 0) FROM workspace_builds
          WHERE workspace_id = $1) AS latest",
    )
    .bind(workspace_id)
    .fetch_one(&mut **tx)
    .await
    .map_err(|error| {
        libredev_common::Error::from_source("check active workspace build", Box::new(error))
    })?;
    let active = row
        .try_get("active")
        .map_err(|error| db_err("read active build flag", error))?;
    let latest = row
        .try_get("latest")
        .map_err(|error| db_err("read latest build number", error))?;
    Ok((active, latest))
}

/// Provisioner state carried forward: the latest build's stored state.
#[allow(dead_code)] // build creation must carry this forward (spec 04); projection writes it today
pub(crate) async fn latest_provisioner_state(
    tx: &mut Transaction<'_, Postgres>,
    workspace_id: Uuid,
) -> Result<Vec<u8>, libredev_common::Error> {
    let state: Option<Vec<u8>> = sqlx::query_scalar(
        "SELECT provisioner_state FROM workspace_builds
         WHERE workspace_id = $1
         ORDER BY build_number DESC LIMIT 1",
    )
    .bind(workspace_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|error| {
        libredev_common::Error::from_source("load prior provisioner state", Box::new(error))
    })?;
    Ok(state.unwrap_or_default())
}

/// Where one build's committed provisioner state came from. `projected` is
/// the authoritative `workspace_builds.provisioner_state` column;
/// `terminal_payload` covers the completion/projection gap (same rule as
/// `workspaces::store::build_pin_state`, applied to one specific build);
/// `empty` means the build committed a terminal job that carried no state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BuildStateSource {
    Projected,
    TerminalPayload,
    Empty,
}

/// One build's committed provisioner state bytes and their origin.
pub(crate) struct BuildState {
    pub state: Vec<u8>,
    pub source: BuildStateSource,
}

impl BuildStateSource {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Projected => "projected",
            Self::TerminalPayload => "terminal_payload",
            Self::Empty => "empty",
        }
    }
}

/// Decode one build's committed state, whether or not its resource projection
/// has run. Mirrors `workspaces::store::build_pin_state` semantics for a
/// single build: the projected column wins when present; otherwise a
/// completed job's terminal payload is the durable source (a completed
/// payload that fails to decode is an internal error rather than a silent
/// empty, while an undecodable failed payload yields no state).
pub(crate) async fn fetch_build_state(
    pool: &sqlx::PgPool,
    build_id: Uuid,
) -> Result<Option<BuildState>, libredev_common::Error> {
    let row = sqlx::query(
        "SELECT b.provisioner_state, j.completed_at,
                COALESCE(j.terminal_payload, '') AS terminal_payload,
                COALESCE(j.error, '') AS error
         FROM workspace_builds b
         JOIN provisioner_jobs j ON j.id = b.job_id
         WHERE b.id = $1",
    )
    .bind(build_id)
    .fetch_optional(pool)
    .await
    .map_err(|error| db_err("load build provisioner state", error))?;
    let Some(row) = row else { return Ok(None) };
    let projected: Option<Vec<u8>> = row
        .try_get("provisioner_state")
        .map_err(|error| db_err("decode build provisioner state", error))?;
    if let Some(state) = projected.filter(|bytes| !bytes.is_empty()) {
        return Ok(Some(BuildState {
            state,
            source: BuildStateSource::Projected,
        }));
    }
    let completed_at: Option<DateTime<Utc>> = row
        .try_get("completed_at")
        .map_err(|error| db_err("decode build completion", error))?;
    let payload: Vec<u8> = row
        .try_get("terminal_payload")
        .map_err(|error| db_err("decode build terminal payload", error))?;
    if completed_at.is_none() || payload.is_empty() {
        return Ok(Some(BuildState {
            state: Vec::new(),
            source: BuildStateSource::Empty,
        }));
    }
    let error: String = row
        .try_get("error")
        .map_err(|error| db_err("decode build job error", error))?;
    let state = if error.is_empty() {
        pb::CompletedJob::decode(payload.as_slice())
            .map_err(|error| {
                libredev_common::Error::internal(format!(
                    "cannot decode completed build state payload: {error}"
                ))
            })?
            .r#type
            .and_then(|kind| match kind {
                pb::completed_job::Type::WorkspaceBuild(build) => Some(build.state),
                _ => None,
            })
    } else {
        pb::FailedJob::decode(payload.as_slice())
            .ok()
            .and_then(|job| job.r#type)
            .map(|kind| match kind {
                pb::failed_job::Type::WorkspaceBuild(build) => build.state,
            })
    };
    Ok(Some(BuildState {
        state: state.filter(|bytes| !bytes.is_empty()).unwrap_or_default(),
        source: BuildStateSource::TerminalPayload,
    }))
}

/// Replace one build's committed provisioner state (the corrupted-state
/// escape hatch). Runs on the caller's transaction so the workspace row lock
/// and the latest-build guard serialize with build enqueue; stamping
/// `updated_at` also keeps the completion projector's replay guard
/// (`build.updated_at >= job.completed_at`) from resurrecting the old state.
pub(crate) async fn replace_build_state_tx(
    tx: &mut Transaction<'_, Postgres>,
    build_id: Uuid,
    state: &[u8],
) -> Result<(), libredev_common::Error> {
    let updated = sqlx::query(
        "UPDATE workspace_builds SET provisioner_state = $2, updated_at = now() WHERE id = $1",
    )
    .bind(build_id)
    .bind(state)
    .execute(&mut **tx)
    .await
    .map_err(|error| db_err("replace build provisioner state", error))?;
    if updated.rows_affected() == 0 {
        return Err(libredev_common::Error::not_found());
    }
    Ok(())
}

/// Log page after `after` (log ids are per-table identity, ascending).
pub(crate) async fn fetch_logs(
    pool: &sqlx::PgPool,
    job_id: Uuid,
    after: i64,
) -> Result<Vec<JobLog>, libredev_common::Error> {
    let rows = sqlx::query(
        "SELECT id, created_at, source, level::text AS level, stage, output
         FROM provisioner_job_logs
         WHERE job_id = $1 AND id > $2
         ORDER BY id LIMIT 500",
    )
    .bind(job_id)
    .bind(after)
    .fetch_all(pool)
    .await
    .map_err(|error| libredev_common::Error::from_source("fetch job logs", Box::new(error)))?;
    Ok(rows
        .iter()
        .map(|row| JobLog {
            id: row.try_get("id").unwrap_or_default(),
            created_at: row.try_get("created_at").unwrap_or_else(|_| Utc::now()),
            source: match row
                .try_get::<String, _>("source")
                .unwrap_or_default()
                .as_str()
            {
                "provisioner_daemon" => LogSourceKind::ProvisionerDaemon,
                "provisioner" => LogSourceKind::Provisioner,
                _ => LogSourceKind::Unknown,
            },
            level: match row
                .try_get::<String, _>("level")
                .unwrap_or_default()
                .as_str()
            {
                "trace" => LogLevel::Trace,
                "debug" => LogLevel::Debug,
                "warn" => LogLevel::Warn,
                "error" => LogLevel::Error,
                _ => LogLevel::Info,
            },
            stage: row.try_get("stage").unwrap_or_default(),
            output: row.try_get("output").unwrap_or_default(),
        })
        .collect())
}

/// Terminal detection for the log stream: canceled jobs are terminal only once
/// completed (running-to-canceling still produces logs).
pub(crate) async fn job_is_terminal(
    pool: &sqlx::PgPool,
    job_id: Uuid,
) -> Result<Option<JobStatus>, libredev_common::Error> {
    let row = sqlx::query("SELECT status::text AS status FROM provisioner_jobs WHERE id = $1")
        .bind(job_id)
        .fetch_optional(pool)
        .await
        .map_err(|error| {
            libredev_common::Error::from_source("fetch job status", Box::new(error))
        })?;
    let Some(row) = row else { return Ok(None) };
    let status = row
        .try_get::<String, _>("status")
        .map_err(|error| db_err("decode job status", error))?;
    let status = parse_job_status(&status);
    Ok(match status {
        JobStatus::Pending | JobStatus::Running | JobStatus::Canceling => None,
        other => Some(other),
    })
}

pub(crate) async fn next_build_number(
    tx: &mut Transaction<'_, Postgres>,
    workspace_id: Uuid,
) -> Result<i32, libredev_common::Error> {
    let (active, latest) = build_guard_state(tx, workspace_id).await?;
    if active {
        return Err(libredev_common::Error::conflict(
            "A workspace build is already active.",
        ));
    }
    Ok(latest + 1)
}

// ---------------------------------------------------------------------------
// Build resources fan-out (GET /builds/{id} `resources`,
// GET /builds/{id}/resources)
// ---------------------------------------------------------------------------

/// Decode a stored `snake_case` enum string onto the wire enum, falling back
/// to the enum's `Unknown` for values newer than this build (same contract as
/// the apps store's converter).
fn wire_value<T: serde::de::DeserializeOwned>(raw: &str) -> T {
    serde_json::from_value(serde_json::Value::String(raw.to_owned())).unwrap_or_else(|_| {
        serde_json::from_str("\"unknown\"").expect("\"unknown\" decodes for every wire enum")
    })
}

#[derive(sqlx::FromRow)]
struct ResourceFanoutRow {
    id: Uuid,
    job_id: Uuid,
    transition: String,
    kind: String,
    name: String,
    hidden: bool,
    icon: String,
    daily_cost_credits: Option<i64>,
    daily_cost_ms: Option<i32>,
    created_at: DateTime<Utc>,
}

#[derive(sqlx::FromRow)]
struct ResourceMetadataFanoutRow {
    workspace_resource_id: Uuid,
    key: String,
    value: Option<String>,
    sensitive: bool,
}

#[derive(sqlx::FromRow)]
struct AgentFanoutRow {
    id: Uuid,
    name: String,
    resource_id: Uuid,
    parent_id: Option<Uuid>,
    architecture: String,
    operating_system: String,
    directory: String,
    version: String,
    connection_timeout_s: i32,
    first_connected_at: Option<DateTime<Utc>>,
    last_connected_at: Option<DateTime<Utc>>,
    disconnected_at: Option<DateTime<Utc>>,
    started_at: Option<DateTime<Utc>>,
    ready_at: Option<DateTime<Utc>>,
    lifecycle_state: String,
    status: String,
    display_apps: Vec<String>,
    environment_variables: serde_json::Value,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

#[derive(sqlx::FromRow)]
struct AgentLogSourceFanoutRow {
    id: Uuid,
    workspace_agent_id: Uuid,
    display_name: String,
    icon: String,
    created_at: DateTime<Utc>,
}

#[derive(sqlx::FromRow)]
struct AgentMetadataFanoutRow {
    agent_id: Uuid,
    key: String,
    value: String,
    sensitive: bool,
    collected_at: DateTime<Utc>,
    age_seconds: i64,
    /// Server-sanitized failure message from the latest collection of this
    /// key (0056); `None` means the latest collection succeeded.
    last_error: Option<String>,
}

#[derive(sqlx::FromRow)]
struct AgentLogBytesRow {
    agent_id: Uuid,
    total: i64,
}

#[derive(sqlx::FromRow)]
struct AgentScriptFanoutRow {
    id: Uuid,
    workspace_agent_id: Uuid,
    log_source_id: Option<Uuid>,
    script: String,
    run_on_start: bool,
    run_on_stop: bool,
    cron: String,
    start_blocks_login: bool,
    timeout_s: i32,
    display_name: String,
    dependencies: serde_json::Value,
    log_path: String,
    resource_address: String,
}

#[derive(serde::Deserialize)]
struct StoredScriptDependency {
    #[serde(alias = "prerequisite_resource_address")]
    resource_address: String,
    requirement: String,
}

fn dashboard_script_resource_address(agent_name: &str, display_name: &str) -> String {
    format!("libredev_agent.{agent_name}.script[\"{display_name}\"]")
}

fn dashboard_scripts(
    rows: Vec<AgentScriptFanoutRow>,
    agent_names: &HashMap<Uuid, String>,
) -> HashMap<Uuid, Vec<Script>> {
    let addresses: HashMap<(Uuid, String), Uuid> = rows
        .iter()
        .map(|row| {
            let address = if row.resource_address.is_empty() {
                dashboard_script_resource_address(
                    agent_names
                        .get(&row.workspace_agent_id)
                        .map_or("", String::as_str),
                    &row.display_name,
                )
            } else {
                row.resource_address.clone()
            };
            ((row.workspace_agent_id, address), row.id)
        })
        .collect();
    let mut by_agent: HashMap<Uuid, Vec<Script>> = HashMap::new();
    for row in rows {
        let agent_name = agent_names
            .get(&row.workspace_agent_id)
            .map_or("", String::as_str);
        let resource_address = if row.resource_address.is_empty() {
            dashboard_script_resource_address(agent_name, &row.display_name)
        } else {
            row.resource_address.clone()
        };
        let stored_dependencies: Vec<StoredScriptDependency> =
            serde_json::from_value(row.dependencies.clone()).unwrap_or_default();
        let dependencies = stored_dependencies
            .into_iter()
            .filter_map(|dependency| {
                let script_id =
                    addresses.get(&(row.workspace_agent_id, dependency.resource_address))?;
                Some(ScriptDependency {
                    script_id: *script_id,
                    requirement: match dependency.requirement.as_str() {
                        "completion" => ScriptDependencyRequirement::Completion,
                        _ => ScriptDependencyRequirement::Success,
                    },
                })
            })
            .collect();
        by_agent
            .entry(row.workspace_agent_id)
            .or_default()
            .push(Script {
                id: row.id,
                log_source_id: row.log_source_id.unwrap_or(Uuid::nil()),
                log_path: row.log_path,
                script: row.script,
                cron: row.cron,
                run_on_start: row.run_on_start,
                run_on_stop: row.run_on_stop,
                start_blocks_login: row.start_blocks_login,
                timeout_ms: i64::from(row.timeout_s).saturating_mul(1000),
                display_name: row.display_name,
                resource_address,
                dependencies,
                exit_code: None,
                status: None,
            });
    }
    by_agent
}

/// Agent connection state, derived from the same liveness stamps the agent
/// control plane writes (`agents::store::touch_liveness` clears
/// `disconnected_at` and refreshes `last_connected_at` on every
/// hello/heartbeat; the scheduler membership sweep sets `disconnected_at`
/// on lease loss and on grace expiry). Connected iff `first_connected_at`
/// is set, `disconnected_at` is clear, AND the row is inside the
/// `agent.disconnect_grace` window bound as `$2::interval`: a silent
/// connection loss (no explicit close, live replica) reads `disconnected`
/// once the grace elapses, matching what the membership reap stamps.
/// Explicit close still answers immediately. `timeout` honors
/// `connection_timeout_s` only when the provisioner recorded a nonzero
/// budget, and applies only to agents that never connected — the grace
/// window never converts a never-connected row.
///
/// Every query embedding this fragment must bind the grace as its second
/// parameter (`chrono::TimeDelta::from_std(config.agent.disconnect_grace)`).
pub const AGENT_STATUS_SQL: &str = "
    (CASE
       WHEN a.first_connected_at IS NOT NULL AND a.disconnected_at IS NULL
            AND COALESCE(a.last_connected_at, a.first_connected_at)
                + $2::interval > now()
       THEN 'connected'
       WHEN a.first_connected_at IS NOT NULL THEN 'disconnected'
       WHEN a.connection_timeout_s > 0
            AND a.created_at + (a.connection_timeout_s * INTERVAL '1 second') < now()
       THEN 'timeout'
       ELSE 'connecting'
     END) AS status";

/// The same connection fact as [`AGENT_STATUS_SQL`]'s `connected` branch,
/// as a boolean (app `connected_agent` state): explicit close, grace
/// expiry, or never-connected all read false. Same `$2::interval` bind.
pub const AGENT_LIVE_SQL: &str = "(a.first_connected_at IS NOT NULL
    AND a.disconnected_at IS NULL
    AND COALESCE(a.last_connected_at, a.first_connected_at) + $2::interval > now())";

/// The `agent.disconnect_grace` value for the `$2::interval` slot of the
/// fragments above. A zero grace is passed through honestly (every
/// heartbeat must outrun the projection); the fallback only covers a
/// duration beyond chrono's interval range.
fn grace_interval(disconnect_grace: std::time::Duration) -> chrono::TimeDelta {
    chrono::TimeDelta::from_std(disconnect_grace)
        .unwrap_or_else(|_| chrono::TimeDelta::seconds(60))
}

/// Fan out one build's provisioned resources with their embedded agents.
/// One batched query set (resources, resource metadata, agents, apps, log
/// sources, agent metadata, log byte totals), not per-row loops.
///
/// Field-honesty notes (documented in the audit):
/// * `instance_id` is empty: `workspace_agent_instances` has no writer yet.
/// * `expanded_directory` mirrors `directory`; agent startup stamps the
///   expanded directory into that column.
/// * `display_apps` comes from `workspace_agents.display_apps`, projected from
///   the provisioner payload; unknown future values decode as `DisplayApp::Unknown`.
/// * `subsystems` and `troubleshooting_url` have no relational home or belong
///   to the agent detail surface; they read as empty. Environment and script
///   configuration come from the same projection as the agent manifest.
/// * `logs_overflowed` is recomputed against the configured per-agent log
///   cap ([`crate::agents::DEFAULT_MAX_AGENT_LOG_BYTES`]) from the stored
///   log total — the same predicate the agent-facing ack applies — instead
///   of claiming "never overflowed". The limit lives in agent-service
///   runtime configuration, not in a column.
/// * Sensitive metadata values are masked (`"[redacted]"`), matching the
///   masking contract on [`libredev_types::resources::ResourceMetadata`].
pub(crate) async fn fetch_build_resources(
    pool: &sqlx::PgPool,
    job_id: Uuid,
    workspace_id: Uuid,
    workspace_build_id: Uuid,
    disconnect_grace: std::time::Duration,
) -> Result<Vec<BuildResource>, libredev_common::Error> {
    let resource_rows = sqlx::query_as::<_, ResourceFanoutRow>(
        "SELECT r.id, r.job_id, r.transition::text AS transition, r.type AS kind,
                r.name, r.hidden, r.icon, r.daily_cost_credits, r.daily_cost_ms, r.created_at
           FROM workspace_resources r
          WHERE r.job_id = $1
          ORDER BY r.name, r.id",
    )
    .bind(job_id)
    .fetch_all(pool)
    .await
    .map_err(|error| db_err("fetch build resources", error))?;
    if resource_rows.is_empty() {
        return Ok(Vec::new());
    }
    let resource_ids: Vec<Uuid> = resource_rows.iter().map(|row| row.id).collect();

    let metadata_rows = sqlx::query_as::<_, ResourceMetadataFanoutRow>(
        "SELECT m.workspace_resource_id, m.key, m.value, m.sensitive
           FROM workspace_resource_metadata m
          WHERE m.workspace_resource_id = ANY($1)
          ORDER BY m.workspace_resource_id, m.id",
    )
    .bind(&resource_ids)
    .fetch_all(pool)
    .await
    .map_err(|error| db_err("fetch build resource metadata", error))?;
    let mut metadata_by_resource: HashMap<Uuid, Vec<ResourceMetadata>> = HashMap::new();
    for row in metadata_rows {
        metadata_by_resource
            .entry(row.workspace_resource_id)
            .or_default()
            .push(ResourceMetadata {
                key: row.key,
                value: if row.sensitive {
                    "[redacted]".to_owned()
                } else {
                    row.value.unwrap_or_default()
                },
                sensitive: row.sensitive,
            });
    }

    let agents_sql = format!(
        "SELECT a.id, a.name, a.resource_id, a.parent_id, a.architecture,
                a.operating_system, a.directory, a.version, a.connection_timeout_s,
                a.first_connected_at, a.last_connected_at, a.disconnected_at,
                a.started_at, a.ready_at, a.lifecycle_state::text AS lifecycle_state,
                {AGENT_STATUS_SQL}, a.display_apps, a.environment_variables,
                a.created_at, a.updated_at
           FROM workspace_agents a
          WHERE a.resource_id = ANY($1) AND a.deleted_at IS NULL
          ORDER BY a.display_order, a.name, a.id"
    );
    let agent_rows = sqlx::query_as::<_, AgentFanoutRow>(sqlx::AssertSqlSafe(agents_sql))
        .bind(&resource_ids)
        .bind(grace_interval(disconnect_grace))
        .fetch_all(pool)
        .await
        .map_err(|error| db_err("fetch build agents", error))?;

    let agents = project_agent_rows(pool, agent_rows, disconnect_grace).await?;
    let mut agents_by_resource: HashMap<Uuid, Vec<Agent>> = HashMap::new();
    for agent in agents {
        agents_by_resource
            .entry(agent.resource_id)
            .or_default()
            .push(agent);
    }

    Ok(resource_rows
        .into_iter()
        .map(|row| BuildResource {
            id: row.id,
            workspace_id,
            workspace_build_id,
            job_id: row.job_id,
            transition: parse_transition(&row.transition),
            kind: row.kind,
            name: row.name,
            hidden: row.hidden,
            icon: row.icon,
            agents: agents_by_resource.remove(&row.id).unwrap_or_default(),
            metadata: metadata_by_resource.remove(&row.id).unwrap_or_default(),
            daily_cost_credits: row.daily_cost_credits,
            daily_cost_ms: row.daily_cost_ms.map(i64::from),
            created_at: row.created_at,
        })
        .collect())
}

/// Project agent rows (already selected via [`AgentFanoutRow`]) onto the
/// [`Agent`] wire type with their apps, log sources, scripts, reported
/// metadata, and log-byte totals. The single-agent detail read
/// ([`fetch_agent_view`]) shares this projector with the build fan-out so
/// the two surfaces cannot drift.
async fn project_agent_rows(
    pool: &sqlx::PgPool,
    agent_rows: Vec<AgentFanoutRow>,
    disconnect_grace: std::time::Duration,
) -> Result<Vec<Agent>, libredev_common::Error> {
    let agent_ids: Vec<Uuid> = agent_rows.iter().map(|row| row.id).collect();
    let agent_names: HashMap<Uuid, String> = agent_rows
        .iter()
        .map(|row| (row.id, row.name.clone()))
        .collect();

    // Apps ride the apps store's row type and converter (`AppRow::to_app`)
    // so the wire shape cannot drift from `GET /api/v1/workspaces/.../apps`.
    // Unlike the apps CRUD path this is scoped to the build's own agents, so
    // no latest-build predicate or per-caller visibility filter applies: the
    // agent ids already pin the resource chain.
    let mut apps_by_agent: HashMap<Uuid, Vec<libredev_types::apps::App>> = HashMap::new();
    let mut log_sources_by_agent: HashMap<Uuid, Vec<LogSource>> = HashMap::new();
    let mut agent_metadata_by_agent: HashMap<Uuid, Vec<AgentMetadataEntry>> = HashMap::new();
    let mut scripts_by_agent: HashMap<Uuid, Vec<Script>> = HashMap::new();
    let mut log_bytes_by_agent: HashMap<Uuid, i64> = HashMap::new();
    if !agent_ids.is_empty() {
        let apps_sql = format!(
            "SELECT ap.id, ap.agent_id, ap.slug, ap.display_name, ap.icon,
                    ap.command, ap.url, ap.external, ap.subdomain, ap.sharing_level,
                    ap.healthcheck_url,
                    EXTRACT(EPOCH FROM ap.healthcheck_interval)::float8
                        AS healthcheck_interval_secs,
                    ap.healthcheck_threshold, ap.tooltip, ap.hidden, ap.open_in,
                    ap.health, ap.display_group, wb.workspace_id, w.owner_id,
                    w.organization_id, w.name AS workspace_name,
                    t.max_port_sharing_level::text AS max_port_share_level,
                    u.username AS owner_name, a.name AS agent_name,
                    {AGENT_LIVE_SQL} AS agent_live
               FROM workspace_apps ap
               JOIN workspace_agents a ON a.id = ap.agent_id AND a.deleted_at IS NULL
               JOIN workspace_resources r ON r.id = a.resource_id
               JOIN workspace_builds wb ON wb.job_id = r.job_id
               JOIN workspaces w ON w.id = wb.workspace_id
               JOIN users u ON u.id = w.owner_id
               JOIN templates t ON t.id = w.template_id
              WHERE ap.agent_id = ANY($1) AND ap.deleted_at IS NULL
              ORDER BY ap.agent_id, ap.display_order, lower(ap.display_name), ap.slug"
        );
        let app_rows = sqlx::query_as::<_, AppRow>(sqlx::AssertSqlSafe(apps_sql))
            .bind(&agent_ids)
            .bind(grace_interval(disconnect_grace))
            .fetch_all(pool)
            .await
            .map_err(|error| db_err("fetch build agent apps", error))?;
        for row in app_rows {
            apps_by_agent
                .entry(row.agent_id)
                .or_default()
                .push(row.to_app());
        }

        let log_source_rows = sqlx::query_as::<_, AgentLogSourceFanoutRow>(
            "SELECT s.id, s.workspace_agent_id, s.display_name, s.icon, s.created_at
               FROM workspace_agent_log_sources s
              WHERE s.workspace_agent_id = ANY($1)
              ORDER BY s.workspace_agent_id, s.created_at, s.id",
        )
        .bind(&agent_ids)
        .fetch_all(pool)
        .await
        .map_err(|error| db_err("fetch build agent log sources", error))?;
        for row in log_source_rows {
            log_sources_by_agent
                .entry(row.workspace_agent_id)
                .or_default()
                .push(LogSource {
                    id: row.id,
                    workspace_agent_id: row.workspace_agent_id,
                    display_name: row.display_name,
                    icon: row.icon,
                    created_at: row.created_at,
                });
        }

        let script_rows = sqlx::query_as::<_, AgentScriptFanoutRow>(
            "SELECT id, workspace_agent_id, log_source_id, script, run_on_start,
                    run_on_stop, cron, start_blocks_login, timeout_s, display_name,
                    dependencies, log_path, resource_address
               FROM workspace_agent_scripts
              WHERE workspace_agent_id = ANY($1)
              ORDER BY workspace_agent_id, created_at, id",
        )
        .bind(&agent_ids)
        .fetch_all(pool)
        .await
        .map_err(|error| db_err("fetch build agent scripts", error))?;
        scripts_by_agent = dashboard_scripts(script_rows, &agent_names);

        let agent_metadata_rows = sqlx::query_as::<_, AgentMetadataFanoutRow>(
            "SELECT d.agent_id, d.key, d.value, d.sensitive, d.collected_at,
                    d.last_error,
                    EXTRACT(EPOCH FROM (now() - d.collected_at))::bigint AS age_seconds
               FROM workspace_agent_metadata d
              WHERE d.agent_id = ANY($1)
              ORDER BY d.agent_id, d.key",
        )
        .bind(&agent_ids)
        .fetch_all(pool)
        .await
        .map_err(|error| db_err("fetch build agent metadata", error))?;
        for row in agent_metadata_rows {
            agent_metadata_by_agent
                .entry(row.agent_id)
                .or_default()
                .push(metadata_entry(row));
        }

        let log_bytes_rows = sqlx::query_as::<_, AgentLogBytesRow>(
            "SELECT l.agent_id, COALESCE(SUM(OCTET_LENGTH(l.output)), 0)::bigint AS total
               FROM workspace_agent_logs l
              WHERE l.agent_id = ANY($1)
              GROUP BY l.agent_id",
        )
        .bind(&agent_ids)
        .fetch_all(pool)
        .await
        .map_err(|error| db_err("fetch build agent log totals", error))?;
        for row in log_bytes_rows {
            log_bytes_by_agent.insert(row.agent_id, row.total);
        }
    }

    let mut agents = Vec::with_capacity(agent_rows.len());
    for row in agent_rows {
        let lifecycle_state: AgentLifecycle = wire_value(&row.lifecycle_state);
        let status: AgentConnectionStatus = wire_value(&row.status);
        // Health rollup for this fan-out: ready lifecycle plus a live
        // connection; there is no stored health column to read.
        let healthy =
            lifecycle_state == AgentLifecycle::Ready && status == AgentConnectionStatus::Connected;
        let reason = if healthy {
            String::new()
        } else if status != AgentConnectionStatus::Connected {
            "agent is not connected".to_owned()
        } else {
            format!("agent lifecycle is {lifecycle_state}")
        };
        let logs_total = log_bytes_by_agent.get(&row.id).copied().unwrap_or(0);
        let environment_variables =
            serde_json::from_value(row.environment_variables.clone()).unwrap_or_default();
        agents.push(Agent {
            id: row.id,
            parent_id: row.parent_id,
            name: row.name,
            resource_id: row.resource_id,
            instance_id: String::new(),
            architecture: row.architecture,
            operating_system: row.operating_system,
            expanded_directory: row.directory.clone(),
            directory: row.directory,
            version: row.version,
            connection_timeout_seconds: row.connection_timeout_s,
            first_connected_at: row.first_connected_at,
            last_connected_at: row.last_connected_at,
            disconnected_at: row.disconnected_at,
            started_at: row.started_at,
            ready_at: row.ready_at,
            status,
            lifecycle_state,
            health: AgentHealth { healthy, reason },
            environment_variables,
            apps: apps_by_agent.remove(&row.id).unwrap_or_default(),
            log_sources: log_sources_by_agent.remove(&row.id).unwrap_or_default(),
            scripts: scripts_by_agent.remove(&row.id).unwrap_or_default(),
            metadata: agent_metadata_by_agent.remove(&row.id).unwrap_or_default(),
            // Resource samples are projected only by the authorized agent-
            // detail read; the build fan-out stays key-omitted so the two
            // surfaces differ honestly (shared core projection, additive
            // detail-only fields).
            resource_stats: None,
            subsystems: Vec::new(),
            display_apps: row
                .display_apps
                .iter()
                .map(|raw| wire_value::<DisplayApp>(raw))
                .collect(),
            troubleshooting_url: String::new(),
            logs_length: i32::try_from(logs_total).unwrap_or(i32::MAX),
            logs_overflowed: logs_total > crate::agents::DEFAULT_MAX_AGENT_LOG_BYTES,
            created_at: row.created_at,
            updated_at: row.updated_at,
        });
    }

    Ok(agents)
}

/// Load one live agent (its latest non-deleted row) projected through the
/// exact same fan-out as [`fetch_build_resources`], so
/// `GET /agents/{agent_id}` and `GET /builds/{buildId}/resources` can never
/// disagree. `None` for unknown or soft-deleted agents; latest-build
/// visibility is the caller's gate (the authorized detail route pairs this
/// with `devcontainers::store::agent_facts`).
pub(crate) async fn fetch_agent_view(
    pool: &sqlx::PgPool,
    agent_id: Uuid,
    disconnect_grace: std::time::Duration,
) -> Result<Option<Agent>, libredev_common::Error> {
    let agents_sql = format!(
        "SELECT a.id, a.name, a.resource_id, a.parent_id, a.architecture,
                a.operating_system, a.directory, a.version, a.connection_timeout_s,
                a.first_connected_at, a.last_connected_at, a.disconnected_at,
                a.started_at, a.ready_at, a.lifecycle_state::text AS lifecycle_state,
                {AGENT_STATUS_SQL}, a.display_apps, a.environment_variables,
                a.created_at, a.updated_at
           FROM workspace_agents a
          WHERE a.id = $1 AND a.deleted_at IS NULL"
    );
    let row = sqlx::query_as::<_, AgentFanoutRow>(sqlx::AssertSqlSafe(agents_sql))
        .bind(agent_id)
        .bind(grace_interval(disconnect_grace))
        .fetch_optional(pool)
        .await
        .map_err(|error| db_err("fetch agent view", error))?;
    let Some(row) = row else {
        return Ok(None);
    };
    let mut agents = project_agent_rows(pool, vec![row], disconnect_grace).await?;
    Ok(agents.pop())
}

/// The reported-metadata projection for one agent, shared by the metadata
/// watch stream with the build fan-out above (same ordering, same sensitive
/// masking — the masked value is all an authorized reader ever sees).
pub(crate) async fn fetch_agent_metadata(
    pool: &sqlx::PgPool,
    agent_id: Uuid,
) -> Result<Vec<AgentMetadataEntry>, libredev_common::Error> {
    let rows = sqlx::query_as::<_, AgentMetadataFanoutRow>(
        "SELECT d.agent_id, d.key, d.value, d.sensitive, d.collected_at,
                d.last_error,
                EXTRACT(EPOCH FROM (now() - d.collected_at))::bigint AS age_seconds
           FROM workspace_agent_metadata d
          WHERE d.agent_id = $1
          ORDER BY d.agent_id, d.key",
    )
    .bind(agent_id)
    .fetch_all(pool)
    .await
    .map_err(|error| db_err("fetch agent metadata", error))?;
    Ok(rows.into_iter().map(metadata_entry).collect())
}

/// Row-to-wire conversion for one reported-metadata row; the single home of
/// the sensitive-value masking contract and of the collector-failure
/// projection: the sanitized stored `last_error` rides through as
/// `AgentMetadataEntry::error` so a failed collection reads as a failure
/// (with the agent's last good value) instead of an empty success-looking
/// row. An empty `error` means the latest collection succeeded.
fn metadata_entry(row: AgentMetadataFanoutRow) -> AgentMetadataEntry {
    AgentMetadataEntry {
        collected_at: Some(row.collected_at),
        age_seconds: row.age_seconds,
        display_name: row.key.clone(),
        key: row.key,
        value: if row.sensitive {
            "[redacted]".to_owned()
        } else {
            row.value
        },
        error: row.last_error.unwrap_or_default(),
    }
}
