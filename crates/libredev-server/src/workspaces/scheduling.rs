//! Workspace autostart/autostop scheduling API.
//!
//! Autostart uses the same five-field, UTC cron parser as prebuild pools. TTLs
//! are stored in milliseconds on the workspace and materialized onto each new
//! start build; changing a positive TTL therefore applies to the next start,
//! while disabling autostop also clears the current start build's deadline.
//! The extend endpoint changes only the current running build's deadline.

use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, State};
use axum::routing::{get, patch, post};
use axum::{Json, Router};
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{PgPool, Postgres, Row, Transaction};
use uuid::Uuid;

use libredev_types::workspaces::{
    AutomaticUpdates, ExtendWorkspaceRequest, UpdateSchedulingRequest, UpdateWorkspaceRequest,
};

use crate::audit::{AuditAction, AuditEvent, AuditResource, AuditResourceType, AuditUser};
use crate::authn::AuthContext;
use crate::authn::store::Role;
use crate::authorization::{Acl, Action, Authz, Resource, resources};
use crate::builds::store as build_store;
use crate::{ApiError, AppState};

use super::deadline::MAX_DEADLINE_DURATION_MS;
use super::schedule_policy::{
    self, DailySchedule, UpdateUserDefaultScheduleRequest, UserDefaultSchedule,
};
use super::store::{self, TemplateRow, WorkspaceRow};
use super::{WorkspaceService, WorkspaceView, validate_workspace_name};

pub(crate) const MIN_TTL_MS: i64 = 60_000;
pub(crate) const MAX_TTL_MS: i64 = 30 * 24 * 60 * 60 * 1000;

/// Read model for the schedule settings page. The policy and permission fields
/// let the UI explain why a control is read-only; the server still rechecks
/// every one of them on mutation.
#[derive(Debug, Clone, Serialize)]
#[allow(clippy::struct_excessive_bools)] // Independent wire-policy flags for the settings UI.
pub struct WorkspaceSchedulingView {
    pub autostart_schedule: Option<String>,
    pub ttl_ms: Option<i64>,
    pub effective_ttl_ms: i64,
    pub default_ttl_ms: i64,
    pub automatic_updates: AutomaticUpdates,
    pub next_start_at: Option<DateTime<Utc>>,
    pub deadline_at: Option<DateTime<Utc>>,
    pub max_deadline_at: Option<DateTime<Utc>>,
    pub allow_user_autostart: bool,
    pub allow_user_autostop: bool,
    pub lock_autostart: bool,
    pub lock_autostop: bool,
    pub lock_updates: bool,
    pub can_update: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct AutostartChange {
    schedule: Option<String>,
    next_start_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct ValidatedScheduling {
    autostart: Option<AutostartChange>,
    /// Stored TTL. Zero is the durable spelling of an explicit disable; NULL
    /// remains useful on creation as "inherit the template default".
    ttl_ms: Option<i64>,
    update_policy: Option<&'static str>,
}

impl ValidatedScheduling {
    fn is_empty(&self) -> bool {
        self.autostart.is_none() && self.ttl_ms.is_none() && self.update_policy.is_none()
    }
}

fn validation(field: &'static str, detail: impl Into<String>) -> libredev_common::Error {
    libredev_common::Error::validation("Invalid workspace scheduling document.")
        .with_validation(field, detail)
}

fn scope_allowed(auth: &AuthContext, scope: &str) -> bool {
    auth.token
        .scopes
        .iter()
        .any(|candidate| candidate == "libredev:all" || candidate == scope)
}

fn require_scope(auth: &AuthContext, scope: &str) -> Result<(), libredev_common::Error> {
    if scope_allowed(auth, scope) {
        Ok(())
    } else {
        Err(libredev_common::Error::forbidden(
            "Token scope does not permit this operation.",
        ))
    }
}

fn workspace_resource(row: &WorkspaceRow) -> Resource {
    Resource::new(resources::WORKSPACE)
        .with_id(row.id)
        .with_owner(row.owner_id)
        .in_org(row.organization_id)
        .with_acl(Acl::from_columns(&row.user_acl, &row.group_acl))
}

async fn rbac_allowed(
    service: &WorkspaceService,
    auth: &AuthContext,
    row: &WorkspaceRow,
    action: Action,
) -> Result<bool, libredev_common::Error> {
    // Keep the scheduling route's existing role semantics while intersecting
    // them with the credential's concrete resource allow-list.
    resource_action(&service.pool, auth, action, &workspace_resource(row)).await
}

async fn require_rbac(
    service: &WorkspaceService,
    auth: &AuthContext,
    row: &WorkspaceRow,
    action: Action,
) -> Result<(), libredev_common::Error> {
    if rbac_allowed(service, auth, row, action).await? {
        Ok(())
    } else {
        Err(libredev_common::Error::forbidden(
            "You do not have permission to perform this action.",
        ))
    }
}

/// Parse and normalize a non-empty cron expression. Workspace schedules have
/// no timezone column, so their documented and evaluated timezone is UTC.
pub(crate) fn normalize_autostart_cron(expression: &str) -> Result<String, libredev_common::Error> {
    schedule_policy::normalize_autostart_cron(expression)
}

/// Compute the first UTC cron minute strictly after `after`.
pub(crate) fn next_start_after(
    expression: &str,
    after: DateTime<Utc>,
) -> Result<DateTime<Utc>, libredev_common::Error> {
    schedule_policy::next_start_after(expression, after, 0)
}

#[allow(clippy::option_option)] // Merge input distinguishes omitted, null, and value.
fn validate_autostart(
    request: &Option<Option<String>>,
    now: DateTime<Utc>,
) -> Result<Option<AutostartChange>, libredev_common::Error> {
    let Some(value) = request else {
        return Ok(None);
    };
    let Some(expression) = value
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
    else {
        return Ok(Some(AutostartChange {
            schedule: None,
            next_start_at: None,
        }));
    };
    let schedule = normalize_autostart_cron(expression)?;
    let next_start_at = next_start_after(&schedule, now)?;
    Ok(Some(AutostartChange {
        schedule: Some(schedule),
        next_start_at: Some(next_start_at),
    }))
}

#[allow(clippy::option_option)] // Merge input distinguishes omitted, null, and value.
fn validate_ttl(request: &Option<Option<i64>>) -> Result<Option<i64>, libredev_common::Error> {
    let Some(value) = request else {
        return Ok(None);
    };
    let ttl = value.unwrap_or(0);
    if ttl < 0 {
        return Err(validation("ttl_ms", "must not be negative"));
    }
    if ttl == 0 {
        return Ok(Some(0));
    }
    let truncated = ttl / MIN_TTL_MS * MIN_TTL_MS;
    if truncated < MIN_TTL_MS {
        return Err(validation("ttl_ms", "must be at least one minute"));
    }
    if truncated > MAX_TTL_MS {
        return Err(validation("ttl_ms", "must not exceed 30 days"));
    }
    Ok(Some(truncated))
}

fn validate_automatic_updates(
    request: Option<AutomaticUpdates>,
) -> Result<Option<&'static str>, libredev_common::Error> {
    match request {
        None => Ok(None),
        Some(AutomaticUpdates::Always) => Ok(Some("automatic")),
        Some(AutomaticUpdates::Never) => Ok(Some("manual")),
        Some(AutomaticUpdates::Unknown) => Err(validation(
            "automatic_updates",
            "must be either 'always' or 'never'",
        )),
    }
}

fn validate_scheduling(
    request: &UpdateSchedulingRequest,
    now: DateTime<Utc>,
) -> Result<ValidatedScheduling, libredev_common::Error> {
    Ok(ValidatedScheduling {
        autostart: validate_autostart(&request.autostart_schedule, now)?,
        ttl_ms: validate_ttl(&request.ttl_ms)?,
        update_policy: validate_automatic_updates(request.automatic_updates)?,
    })
}

fn validate_extend(request: &ExtendWorkspaceRequest) -> Result<Duration, libredev_common::Error> {
    if !(MIN_TTL_MS..=MAX_TTL_MS).contains(&request.duration_ms) {
        return Err(validation(
            "duration_ms",
            "must be between one minute and 30 days",
        ));
    }
    Duration::try_milliseconds(request.duration_ms)
        .ok_or_else(|| validation("duration_ms", "duration is too large"))
}

fn automatic_updates(row: &WorkspaceRow) -> AutomaticUpdates {
    if row.update_policy == "automatic" {
        AutomaticUpdates::Always
    } else {
        AutomaticUpdates::Never
    }
}

fn effective_ttl_ms(row: &WorkspaceRow, template: &TemplateRow) -> i64 {
    let ttl = if template.allow_user_autostop {
        row.auto_stop_ttl_ms.unwrap_or(template.default_ttl_ms)
    } else {
        template.default_ttl_ms
    };
    ttl.max(0)
}

impl WorkspaceService {
    async fn scheduling_view(
        &self,
        auth: &AuthContext,
        row: &WorkspaceRow,
        template: &TemplateRow,
    ) -> Result<WorkspaceSchedulingView, libredev_common::Error> {
        let latest = build_store::latest_build_for_workspace(&self.pool, row.id).await?;
        let can_update = scope_allowed(auth, "workspace:update")
            && rbac_allowed(self, auth, row, Action::Update).await?;
        Ok(WorkspaceSchedulingView {
            autostart_schedule: row.autostart_cron.clone(),
            ttl_ms: row.auto_stop_ttl_ms,
            effective_ttl_ms: effective_ttl_ms(row, template),
            default_ttl_ms: template.default_ttl_ms,
            automatic_updates: automatic_updates(row),
            next_start_at: row.next_start_at,
            deadline_at: latest.as_ref().and_then(|build| build.deadline_at),
            max_deadline_at: latest.and_then(|build| build.max_deadline_at),
            allow_user_autostart: template.allow_user_autostart,
            allow_user_autostop: template.allow_user_autostop,
            lock_autostart: row.lock_autostart,
            lock_autostop: row.lock_autostop,
            lock_updates: row.lock_updates,
            can_update,
        })
    }

    async fn template(&self, row: &WorkspaceRow) -> Result<TemplateRow, libredev_common::Error> {
        store::fetch_template(&self.pool, row.template_id)
            .await?
            .ok_or_else(libredev_common::Error::not_found)
    }

    /// `GET /workspaces/{id}/scheduling`.
    pub async fn scheduling(
        &self,
        auth: &AuthContext,
        workspace_id: Uuid,
    ) -> Result<WorkspaceSchedulingView, libredev_common::Error> {
        require_scope(auth, "read")?;
        let row = store::fetch_workspace(&self.pool, workspace_id)
            .await?
            .ok_or_else(libredev_common::Error::not_found)?;
        self.require_access_for(auth, &row).await?;
        require_rbac(self, auth, &row, Action::Read).await?;
        let template = self.template(&row).await?;
        self.scheduling_view(auth, &row, &template).await
    }

    fn check_schedule_policy(
        row: &WorkspaceRow,
        template: &TemplateRow,
        validated: &ValidatedScheduling,
    ) -> Result<(), libredev_common::Error> {
        if validated.is_empty() {
            return Ok(());
        }
        if row.is_prebuild {
            return Err(libredev_common::Error::conflict(
                "Workspace-level scheduling is not supported for prebuilt workspaces.",
            ));
        }
        if validated.autostart.is_some() {
            if !template.allow_user_autostart {
                return Err(validation(
                    "autostart_schedule",
                    "autostart is not allowed for workspaces using this template",
                ));
            }
            if row.lock_autostart {
                return Err(libredev_common::Error::conflict(
                    "Autostart is locked for this workspace.",
                ));
            }
        }
        if validated.ttl_ms.is_some() {
            if !template.allow_user_autostop {
                return Err(validation(
                    "ttl_ms",
                    "custom autostop is not allowed for workspaces using this template",
                ));
            }
            if row.lock_autostop {
                return Err(libredev_common::Error::conflict(
                    "Autostop is locked for this workspace.",
                ));
            }
        }
        if validated.update_policy.is_some() && row.lock_updates {
            return Err(libredev_common::Error::conflict(
                "Automatic updates are locked for this workspace.",
            ));
        }
        Ok(())
    }

    async fn update_scheduling_tx(
        &self,
        auth: &AuthContext,
        workspace_id: Uuid,
        name: Option<String>,
        mut validated: ValidatedScheduling,
    ) -> Result<(), libredev_common::Error> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|error| store::db_err("begin scheduling update", error))?;
        let row = store::lock_workspace_for_update(&mut tx, workspace_id)
            .await?
            .ok_or_else(libredev_common::Error::not_found)?;
        self.require_access_for(auth, &row).await?;
        require_rbac(self, auth, &row, Action::Update).await?;
        let template = self.template(&row).await?;
        let template_schedule = schedule_policy::template_policy_tx(&mut tx, template.id).await?;
        if let Some(change) = validated.autostart.as_mut() {
            change.next_start_at = match change.schedule.as_deref() {
                Some(cron) => schedule_policy::next_start_after(
                    cron,
                    Utc::now(),
                    template_schedule.autostart_block_days,
                )
                .ok(),
                None => None,
            };
        }
        Self::check_schedule_policy(&row, &template, &validated)?;

        if let Some(new_name) = name.as_deref().filter(|name| *name != row.name.as_str()) {
            if !template.allow_renames && auth.user.role != Role::Owner {
                return Err(validation(
                    "name",
                    "workspace renames are not enabled for this template",
                ));
            }
            validate_workspace_name(new_name)?;
        }

        let autostart = validated.autostart.as_ref();
        let update = sqlx::query(
            "UPDATE workspaces
             SET name = COALESCE($2, name),
                 autostart_cron = CASE WHEN $3 THEN $4 ELSE autostart_cron END,
                 next_start_at = CASE WHEN $3 THEN $5 ELSE next_start_at END,
                 auto_stop_ttl_ms = CASE WHEN $6 THEN $7 ELSE auto_stop_ttl_ms END,
                 update_policy = CASE
                     WHEN $8 THEN $9::workspace_update_policy ELSE update_policy END,
                 updated_at = now()
             WHERE id = $1 AND deleted_at IS NULL
             RETURNING owner_id",
        )
        .bind(workspace_id)
        .bind(name.as_deref())
        .bind(autostart.is_some())
        .bind(autostart.and_then(|change| change.schedule.as_deref()))
        .bind(autostart.and_then(|change| change.next_start_at))
        .bind(validated.ttl_ms.is_some())
        .bind(validated.ttl_ms)
        .bind(validated.update_policy.is_some())
        .bind(validated.update_policy)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|error| {
            if error
                .as_database_error()
                .is_some_and(|database| database.code().as_deref() == Some("23505"))
            {
                validation("name", "a workspace with this name already exists")
            } else {
                store::db_err("update workspace scheduling", error)
            }
        })?;
        let Some(update) = update else {
            return Err(libredev_common::Error::not_found());
        };
        let owner_id: Uuid = update
            .try_get("owner_id")
            .map_err(|error| store::db_err("decode scheduling update owner", error))?;

        // Disabling autostop is the one TTL edit that also changes the current
        // build. Positive TTL edits intentionally apply on the next start.
        if validated.ttl_ms == Some(0) {
            sqlx::query(
                "UPDATE workspace_builds b
                 SET deadline_at = NULL,
                     deadline_reason = 'autostop_disabled',
                     deadline_changed_at = now(),
                     deadline_changed_by = $2,
                     updated_at = now()
                 WHERE b.id = (
                     SELECT latest.id FROM workspace_builds latest
                     WHERE latest.workspace_id = $1
                     ORDER BY latest.build_number DESC LIMIT 1
                 )
                   AND b.transition = 'start'",
            )
            .bind(workspace_id)
            .bind(auth.user.id)
            .execute(&mut *tx)
            .await
            .map_err(|error| store::db_err("clear current autostop deadline", error))?;
        }

        crate::realtime::wake::workspace_in_tx(
            &mut tx,
            owner_id,
            &crate::realtime::wake::workspace_status(workspace_id),
        )
        .await?;
        tx.commit()
            .await
            .map_err(|error| store::db_err("commit scheduling update", error))?;
        crate::realtime::wake::workspace_local(
            owner_id,
            &crate::realtime::wake::workspace_status(workspace_id),
        )
        .await;
        Ok(())
    }

    /// `PUT /workspaces/{id}/scheduling`. Omitted fields are unchanged; an
    /// explicit null autostart clears it and a null/zero TTL disables autostop.
    pub async fn update_scheduling(
        &self,
        auth: &AuthContext,
        workspace_id: Uuid,
        request: UpdateSchedulingRequest,
    ) -> Result<WorkspaceSchedulingView, libredev_common::Error> {
        require_scope(auth, "workspace:update")?;
        let validated = validate_scheduling(&request, Utc::now())?;
        self.update_scheduling_tx(auth, workspace_id, None, validated)
            .await?;
        let row = store::fetch_workspace(&self.pool, workspace_id)
            .await?
            .ok_or_else(libredev_common::Error::not_found)?;
        let template = self.template(&row).await?;
        self.scheduling_view(auth, &row, &template).await
    }

    /// `PATCH /workspaces/{id}` for the existing rename client and the same
    /// scheduling fields accepted by the dedicated scheduling resource.
    pub async fn update(
        &self,
        auth: &AuthContext,
        workspace_id: Uuid,
        request: UpdateWorkspaceRequest,
    ) -> Result<WorkspaceView, libredev_common::Error> {
        require_scope(auth, "workspace:update")?;
        if let Some(name) = request.name.as_deref() {
            validate_workspace_name(name)?;
        }
        let scheduling = UpdateSchedulingRequest {
            autostart_schedule: request.autostart_schedule.clone(),
            ttl_ms: request.ttl_ms,
            automatic_updates: request.automatic_updates,
        };
        let validated = validate_scheduling(&scheduling, Utc::now())?;
        self.update_scheduling_tx(auth, workspace_id, request.name, validated)
            .await?;
        self.view(workspace_id, auth.user.id).await
    }

    /// `POST /workspaces/{id}/extend`: add a duration to the current running
    /// build's existing autostop deadline.
    pub async fn extend(
        &self,
        auth: &AuthContext,
        workspace_id: Uuid,
        request: ExtendWorkspaceRequest,
    ) -> Result<WorkspaceView, libredev_common::Error> {
        require_scope(auth, "workspace:update")?;
        let duration = validate_extend(&request)?;
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|error| store::db_err("begin deadline extension", error))?;
        let row = store::lock_workspace_for_update(&mut tx, workspace_id)
            .await?
            .ok_or_else(libredev_common::Error::not_found)?;
        self.require_access_for(auth, &row).await?;
        require_rbac(self, auth, &row, Action::Update).await?;
        let template = self.template(&row).await?;
        if row.is_prebuild {
            return Err(libredev_common::Error::conflict(
                "Deadline extension is not supported for prebuilt workspaces.",
            ));
        }
        if !template.allow_user_autostop {
            return Err(validation(
                "duration_ms",
                "custom autostop is not allowed for workspaces using this template",
            ));
        }
        if row.lock_autostop {
            return Err(libredev_common::Error::conflict(
                "Autostop is locked for this workspace.",
            ));
        }

        let latest = sqlx::query(
            "SELECT b.id, b.deadline_at, b.max_deadline_at,
                    b.transition::text AS transition, j.status::text AS job_status
             FROM workspace_builds b
             JOIN provisioner_jobs j ON j.id = b.job_id
             WHERE b.workspace_id = $1
             ORDER BY b.build_number DESC LIMIT 1
             FOR UPDATE OF b",
        )
        .bind(workspace_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|error| store::db_err("lock latest build for extension", error))?
        .ok_or_else(|| libredev_common::Error::conflict("Workspace has no build to extend."))?;
        let transition: String = latest
            .try_get("transition")
            .map_err(|error| store::db_err("decode build transition", error))?;
        let job_status: String = latest
            .try_get("job_status")
            .map_err(|error| store::db_err("decode build job status", error))?;
        if transition != "start" || job_status != "succeeded" || row.dormant_at.is_some() {
            return Err(libredev_common::Error::conflict(
                "Workspace must be running with a completed start build.",
            ));
        }
        let build_id: Uuid = latest
            .try_get("id")
            .map_err(|error| store::db_err("decode build id", error))?;
        let deadline: Option<DateTime<Utc>> = latest
            .try_get("deadline_at")
            .map_err(|error| store::db_err("decode build deadline", error))?;
        let max_deadline: Option<DateTime<Utc>> = latest
            .try_get("max_deadline_at")
            .map_err(|error| store::db_err("decode build max deadline", error))?;
        let Some(deadline) = deadline else {
            return Err(libredev_common::Error::conflict(
                "Workspace shutdown is manual; enable a TTL before extending it.",
            ));
        };
        let new_deadline = deadline
            .checked_add_signed(duration)
            .ok_or_else(|| validation("duration_ms", "extended deadline is out of range"))?;
        if new_deadline < Utc::now() + Duration::minutes(1) {
            return Err(validation(
                "duration_ms",
                "extended deadline must be at least one minute in the future",
            ));
        }
        if max_deadline.is_some_and(|maximum| new_deadline > maximum) {
            return Err(validation(
                "duration_ms",
                "extended deadline exceeds the template maximum",
            ));
        }
        sqlx::query(
            "UPDATE workspace_builds
             SET deadline_at = $2,
                 deadline_reason = 'user_changed',
                 deadline_changed_at = now(),
                 deadline_changed_by = $3,
                 updated_at = now()
             WHERE id = $1",
        )
        .bind(build_id)
        .bind(new_deadline)
        .bind(auth.user.id)
        .execute(&mut *tx)
        .await
        .map_err(|error| store::db_err("extend workspace deadline", error))?;
        crate::realtime::wake::workspace_in_tx(
            &mut tx,
            row.owner_id,
            &crate::realtime::wake::workspace_status(workspace_id),
        )
        .await?;
        tx.commit()
            .await
            .map_err(|error| store::db_err("commit deadline extension", error))?;
        crate::realtime::wake::workspace_local(
            row.owner_id,
            &crate::realtime::wake::workspace_status(workspace_id),
        )
        .await;
        self.view(workspace_id, auth.user.id).await
    }
}

fn body_error(error: JsonRejection, noun: &str) -> ApiError {
    ApiError::from(
        libredev_common::Error::validation(format!(
            "Request body must be a valid {noun} document."
        ))
        .with_detail(error.body_text()),
    )
}

async fn get_scheduling(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(workspace_id): Path<Uuid>,
) -> Result<Json<WorkspaceSchedulingView>, ApiError> {
    let service = WorkspaceService::from_state(&state)?;
    Ok(Json(service.scheduling(&auth, workspace_id).await?))
}

async fn put_scheduling(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(workspace_id): Path<Uuid>,
    body: Result<Json<UpdateSchedulingRequest>, JsonRejection>,
) -> Result<Json<WorkspaceSchedulingView>, ApiError> {
    let Json(request) = body.map_err(|error| body_error(error, "workspace scheduling"))?;
    auth.require_scope("workspace:update")?;
    validate_scheduling(&request, Utc::now())?;
    let service = WorkspaceService::from_state(&state)?;
    Ok(Json(
        service
            .update_scheduling(&auth, workspace_id, request)
            .await?,
    ))
}

async fn patch_workspace(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(workspace_id): Path<Uuid>,
    body: Result<Json<UpdateWorkspaceRequest>, JsonRejection>,
) -> Result<Json<WorkspaceView>, ApiError> {
    let Json(request) = body.map_err(|error| body_error(error, "workspace update"))?;
    auth.require_scope("workspace:update")?;
    if let Some(name) = request.name.as_deref() {
        validate_workspace_name(name)?;
    }
    validate_scheduling(
        &UpdateSchedulingRequest {
            autostart_schedule: request.autostart_schedule.clone(),
            ttl_ms: request.ttl_ms,
            automatic_updates: request.automatic_updates,
        },
        Utc::now(),
    )?;
    let service = WorkspaceService::from_state(&state)?;
    Ok(Json(service.update(&auth, workspace_id, request).await?))
}

async fn extend_workspace(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(workspace_id): Path<Uuid>,
    body: Result<Json<ExtendWorkspaceRequest>, JsonRejection>,
) -> Result<Json<WorkspaceView>, ApiError> {
    let Json(request) = body.map_err(|error| body_error(error, "workspace extension"))?;
    auth.require_scope("workspace:update")?;
    validate_extend(&request)?;
    let service = WorkspaceService::from_state(&state)?;
    Ok(Json(service.extend(&auth, workspace_id, request).await?))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuietHoursView {
    pub raw_schedule: String,
    pub user_set: bool,
    pub user_can_set: bool,
    pub time: String,
    pub timezone: String,
    pub next: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateQuietHoursRequest {
    pub schedule: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeploymentQuietHoursView {
    pub raw_schedule: String,
    pub allow_custom: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateDeploymentQuietHoursRequest {
    pub schedule: String,
    pub allow_custom: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TemplateScheduleView {
    pub autostop_requirement_days_of_week: u8,
    pub autostop_requirement_weeks: i64,
    pub autostart_block_days_of_week: u8,
    pub allow_user_autostart: bool,
    pub allow_user_autostop: bool,
    /// Failed-build cleanup grace in milliseconds (0 = never clean up failed
    /// builds; column `failure_ttl_ms`). The scheduler reads it live, so
    /// writes here apply to existing workspaces on the next sweep.
    pub failure_ttl_ms: i64,
    /// Inactivity window before dormancy in milliseconds (0 = never dormant;
    /// column `dormant_after_ms`). Live-read by the scheduler sweep.
    pub dormant_after_ms: i64,
    /// Delay after dormancy before auto-deletion in milliseconds
    /// (0 = never auto-delete; column `auto_delete_when_dormant_ms`).
    /// Live-read, including for workspaces already dormant.
    pub auto_delete_when_dormant_ms: i64,
    /// Activity-bump window in milliseconds (0 = usage pings never extend the
    /// autostop deadline; column `activity_bump_ms`). Ordinary `now + bump`
    /// targets become `autostart + effective TTL` only on a strict crossing of
    /// a future allowed autostart; existing deadlines move forward only and
    /// remain max-capped. Live-read per ping.
    pub activity_bump_ms: i64,
    /// Whether workspace users may cancel running jobs of this template's
    /// workspaces (column `allow_user_cancel_jobs`). Enforcement reads it live.
    /// When false, ONLY the deployment owner role overrides a running-job denial
    /// after the normal authorization ceiling; workspace ownership alone does
    /// NOT override it. Pending-job cancellation remains exempt.
    pub allow_user_cancel_jobs: bool,
    pub can_update: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UpdateTemplateScheduleRequest {
    #[serde(default)]
    pub autostop_requirement_days_of_week: Option<u8>,
    #[serde(default)]
    pub autostop_requirement_weeks: Option<i64>,
    #[serde(default)]
    pub autostart_block_days_of_week: Option<u8>,
    #[serde(default)]
    pub allow_user_autostart: Option<bool>,
    #[serde(default)]
    pub allow_user_autostop: Option<bool>,
    /// Failed-build cleanup grace in milliseconds (maximum 100 years); zero
    /// explicitly disables cleanup, absent keeps the stored value.
    #[serde(default)]
    pub failure_ttl_ms: Option<i64>,
    /// Dormancy inactivity window in milliseconds (maximum 100 years); zero
    /// explicitly disables dormancy, absent keeps the stored value.
    #[serde(default)]
    pub dormant_after_ms: Option<i64>,
    /// Dormant auto-delete delay in milliseconds (maximum 100 years); zero
    /// explicitly stops auto-deletion, absent keeps the stored value.
    #[serde(default)]
    pub auto_delete_when_dormant_ms: Option<i64>,
    /// Activity-bump window in milliseconds (maximum 100 years); zero explicitly
    /// disables the bump. Ordinary `now + bump` targets become
    /// `autostart + effective TTL` only on a strict crossing of a future allowed
    /// autostart; existing deadlines move forward only and remain max-capped.
    /// Absent keeps the stored value.
    #[serde(default)]
    pub activity_bump_ms: Option<i64>,
    /// With `false`, ONLY the deployment owner role overrides the running-job
    /// restriction after the normal authorization ceiling; workspace ownership
    /// alone does NOT override it. Pending-job cancellation remains exempt.
    /// `true` restores ordinary cancellation. Absent keeps the stored value.
    #[serde(default)]
    pub allow_user_cancel_jobs: Option<bool>,
}

fn validate_template_schedule(
    request: &UpdateTemplateScheduleRequest,
) -> Result<(), libredev_common::Error> {
    if request
        .autostop_requirement_days_of_week
        .is_some_and(|days| days > 127)
        || request
            .autostart_block_days_of_week
            .is_some_and(|days| days > 127)
    {
        return Err(validation(
            "days_of_week",
            "bitmap bits beyond Sunday are not allowed",
        ));
    }
    if request
        .autostop_requirement_weeks
        .is_some_and(|weeks| !(0..=16).contains(&weeks))
    {
        return Err(validation(
            "autostop_requirement_weeks",
            "must be between 0 and 16",
        ));
    }
    // Lifecycle-policy timing columns: a present key must be non-negative and
    // within the shared deadline arithmetic ceiling (zero is the explicit
    // disabled value), an absent key is "leave unchanged".
    for (field, value) in [
        ("failure_ttl_ms", request.failure_ttl_ms),
        ("dormant_after_ms", request.dormant_after_ms),
        ("auto_delete_when_dormant_ms", request.auto_delete_when_dormant_ms),
        ("activity_bump_ms", request.activity_bump_ms),
    ] {
        if value.is_some_and(|ms| ms < 0) {
            return Err(validation(field, "must not be negative"));
        }
        if value.is_some_and(|ms| ms > MAX_DEADLINE_DURATION_MS) {
            return Err(validation(
                field,
                format!("must not exceed {MAX_DEADLINE_DURATION_MS} ms (100 years)"),
            ));
        }
    }
    Ok(())
}

fn quiet_hours_view(
    resolved: schedule_policy::ResolvedQuietHours,
    now: DateTime<Utc>,
) -> QuietHoursView {
    let Some(schedule) = resolved.schedule else {
        return QuietHoursView {
            raw_schedule: String::new(),
            user_set: resolved.user_set,
            user_can_set: resolved.user_can_set,
            time: String::new(),
            timezone: "UTC".to_owned(),
            next: None,
        };
    };
    let next = schedule.next_after(now);
    QuietHoursView {
        raw_schedule: schedule.raw.clone(),
        user_set: resolved.user_set,
        user_can_set: resolved.user_can_set,
        time: schedule.time(),
        timezone: schedule.timezone_name(),
        next,
    }
}

async fn lookup_schedule_user(
    pool: &PgPool,
    auth: &AuthContext,
    raw: &str,
) -> Result<Uuid, libredev_common::Error> {
    if raw == "me" {
        return Ok(auth.user.id);
    }
    if let Ok(id) = Uuid::parse_str(raw) {
        return Ok(id);
    }
    sqlx::query_scalar("SELECT id FROM users WHERE username = $1 AND deleted_at IS NULL")
        .bind(raw)
        .fetch_optional(pool)
        .await
        .map_err(|error| store::db_err("resolve schedule user", error))?
        .ok_or_else(libredev_common::Error::not_found)
}

async fn resolve_schedule_user(
    pool: &PgPool,
    auth: &AuthContext,
    raw: &str,
) -> Result<Uuid, libredev_common::Error> {
    let id = lookup_schedule_user(pool, auth, raw).await?;
    if id != auth.user.id && auth.user.role != Role::Owner {
        return Err(libredev_common::Error::forbidden(
            "You can only manage your own schedule settings.",
        ));
    }
    Ok(id)
}

/// Cross-user quiet-hours administration is deliberately separate from the
/// legacy schedule resolver. Self-service retains its existing checks; a
/// foreign target requires both the narrow user-administration scope and the
/// same concrete-principal RBAC used by user profile administration.
async fn require_quiet_hours_delegation(
    state: &AppState,
    auth: &AuthContext,
    user_id: Uuid,
    action: Action,
) -> Result<(), ApiError> {
    auth.require_scope("user:manage")?;
    let authz = crate::authorization::Authorizer::from_context(state, auth).await?;
    crate::users::require_principal_action(state, &authz, user_id, resources::USER, action).await
}

async fn resource_action(
    pool: &PgPool,
    auth: &AuthContext,
    action: Action,
    resource: &Resource,
) -> Result<bool, libredev_common::Error> {
    let mut resolved = Authz::new(pool.clone())
        .resolve_user(auth.user.id, auth.user.role == Role::Owner)
        .await
        .map_err(|error| {
            libredev_common::Error::internal("Authorization is unavailable.")
                .with_detail(error.to_string())
        })?;
    resolved.actor.scope = auth.authorization_scope();
    Ok(
        crate::authorization::evaluate(&resolved.actor, &resolved.grants, action, resource)
            .is_allow(),
    )
}

async fn template_action(
    pool: &PgPool,
    auth: &AuthContext,
    template: &TemplateRow,
    action: Action,
) -> Result<bool, libredev_common::Error> {
    let resource = Resource::new(resources::TEMPLATE)
        .with_id(template.id)
        .with_owner(template.created_by)
        .in_org(template.organization_id)
        .with_acl(Acl::from_columns(&template.user_acl, &template.group_acl));
    resource_action(pool, auth, action, &resource).await
}

const DEPLOYMENT_RESOURCE: &str = "deployment";

async fn require_deployment_action(
    pool: &PgPool,
    auth: &AuthContext,
    action: Action,
) -> Result<(), libredev_common::Error> {
    // Deployment settings are an ID-less site pseudo-resource. A PAT resource
    // allow-list therefore cannot prove that this global resource is included;
    // fail closed rather than treating the type-set check as unrestricted.
    if auth
        .authorization_scope()
        .is_some_and(|scope| !scope.any_resource)
    {
        return Err(libredev_common::Error::forbidden(
            "You do not have permission to perform this action.",
        ));
    }
    if resource_action(pool, auth, action, &Resource::new(DEPLOYMENT_RESOURCE)).await? {
        return Ok(());
    }
    Err(libredev_common::Error::forbidden(
        "You do not have permission to perform this action.",
    ))
}

async fn template_schedule_view(
    pool: &PgPool,
    auth: &AuthContext,
    template: &TemplateRow,
) -> Result<TemplateScheduleView, libredev_common::Error> {
    let policy = {
        let mut tx = pool
            .begin()
            .await
            .map_err(|error| store::db_err("begin template schedule read", error))?;
        let policy = schedule_policy::template_policy_tx(&mut tx, template.id).await?;
        tx.rollback()
            .await
            .map_err(|error| store::db_err("rollback template schedule read", error))?;
        policy
    };
    // The lifecycle-policy columns are read here rather than through
    // `store::fetch_template`'s `TemplateRow`: that row type is shared by the
    // workspace routes and stays lean; this route alone answers the policy
    // surface, so the extra columns ride on their own point read.
    let row = sqlx::query(
        "SELECT failure_ttl_ms, dormant_after_ms, auto_delete_when_dormant_ms,
                activity_bump_ms, allow_user_cancel_jobs
         FROM templates WHERE id = $1 AND deleted_at IS NULL",
    )
    .bind(template.id)
    .fetch_optional(pool)
    .await
    .map_err(|error| store::db_err("fetch template lifecycle policy", error))?
    .ok_or_else(libredev_common::Error::not_found)?;
    Ok(TemplateScheduleView {
        autostop_requirement_days_of_week: policy.autostop_days,
        autostop_requirement_weeks: policy.autostop_weeks,
        autostart_block_days_of_week: policy.autostart_block_days,
        allow_user_autostart: template.allow_user_autostart,
        allow_user_autostop: template.allow_user_autostop,
        failure_ttl_ms: row
            .try_get("failure_ttl_ms")
            .map_err(|error| store::db_err("decode template failure_ttl_ms", error))?,
        dormant_after_ms: row
            .try_get("dormant_after_ms")
            .map_err(|error| store::db_err("decode template dormant_after_ms", error))?,
        auto_delete_when_dormant_ms: row.try_get("auto_delete_when_dormant_ms").map_err(
            |error| store::db_err("decode template auto_delete_when_dormant_ms", error),
        )?,
        activity_bump_ms: row
            .try_get("activity_bump_ms")
            .map_err(|error| store::db_err("decode template activity_bump_ms", error))?,
        allow_user_cancel_jobs: row.try_get("allow_user_cancel_jobs").map_err(
            |error| store::db_err("decode template allow_user_cancel_jobs", error),
        )?,
        can_update: scope_allowed(auth, "template:manage")
            && template_action(pool, auth, template, Action::Update).await?,
    })
}

/// Validate and normalize the complete merged default document. The merge
/// happens before this point, so supplied values are checked exactly as if
/// the user had sent the whole document, and preserved values re-pass the
/// same checks they were stored with.
fn normalize_default_schedule(
    input: &UserDefaultSchedule,
) -> Result<UserDefaultSchedule, libredev_common::Error> {
    let autostart_schedule = if input.autostart_schedule.trim().is_empty() {
        String::new()
    } else {
        let schedule = schedule_policy::normalize_autostart_cron(&input.autostart_schedule)?;
        // Match direct scheduling validation before any transaction writes.
        schedule_policy::next_start_after(&schedule, Utc::now(), 0)?;
        schedule
    };
    let ttl_ms = match input.ttl_ms {
        None => None,
        Some(0) => Some(0),
        Some(value) => validate_ttl(&Some(Some(value)))?,
    };
    Ok(UserDefaultSchedule {
        autostart_schedule,
        ttl_ms,
        apply_to_existing_workspaces: input.apply_to_existing_workspaces,
        excluded_workspace_ids: input.excluded_workspace_ids.clone(),
    })
}

/// Apply a complete default document to each included workspace. Exclusions
/// are the explicit skip mechanism; every other workspace must pass the same
/// scoped update and policy checks as the direct scheduling route. Any error
/// aborts the caller's transaction, including the saved default and earlier
/// workspace updates.
async fn apply_default_to_existing_tx(
    service: &WorkspaceService,
    tx: &mut Transaction<'_, Postgres>,
    auth: &AuthContext,
    user_id: Uuid,
    schedule: &UserDefaultSchedule,
) -> Result<(), libredev_common::Error> {
    if !schedule.apply_to_existing_workspaces {
        return Ok(());
    }
    let rows = sqlx::query(
        "SELECT id FROM workspaces
         WHERE owner_id = $1 AND deleted_at IS NULL AND is_prebuild = false
         ORDER BY id",
    )
    .bind(user_id)
    .fetch_all(&mut **tx)
    .await
    .map_err(|error| store::db_err("list workspaces for default schedule", error))?;
    for candidate in rows {
        let workspace_id: Uuid = candidate
            .try_get("id")
            .map_err(|error| store::db_err("decode workspace id", error))?;
        if schedule.excluded_workspace_ids.contains(&workspace_id) {
            continue;
        }
        let row = store::lock_workspace_for_update(tx, workspace_id)
            .await?
            .ok_or_else(libredev_common::Error::not_found)?;
        if row.owner_id != user_id {
            // The ID list and the row lock are separate statements. Never let
            // a concurrent ownership change redirect this bulk update.
            return Err(libredev_common::Error::not_found());
        }
        // Keep the direct route's 404-for-unreadable and 403-for-readable but
        // non-updatable contract, now with the PAT resource scope attached.
        service.require_access_for(auth, &row).await?;
        require_rbac(service, auth, &row, Action::Update).await?;
        let template = service.template(&row).await?;
        let template_schedule = schedule_policy::template_policy_tx(tx, template.id).await?;
        let mut validated = ValidatedScheduling {
            autostart: Some(AutostartChange {
                schedule: (!schedule.autostart_schedule.is_empty())
                    .then(|| schedule.autostart_schedule.clone()),
                next_start_at: None,
            }),
            // NULL remains the durable "inherit the template TTL" spelling;
            // zero is only the policy-check representation of that change.
            ttl_ms: Some(schedule.ttl_ms.unwrap_or(0)),
            update_policy: None,
        };
        if let Some(change) = validated.autostart.as_mut()
            && let Some(cron) = change.schedule.as_deref()
        {
            change.next_start_at = schedule_policy::next_start_after(
                cron,
                Utc::now(),
                template_schedule.autostart_block_days,
            )
            .ok();
        }
        WorkspaceService::check_schedule_policy(&row, &template, &validated)?;
        let next_start_at = validated
            .autostart
            .as_ref()
            .and_then(|change| change.next_start_at);
        sqlx::query(
            "UPDATE workspaces
             SET autostart_cron = $2, next_start_at = $3,
                 auto_stop_ttl_ms = $4, updated_at = now()
             WHERE id = $1 AND deleted_at IS NULL",
        )
        .bind(workspace_id)
        .bind(
            validated
                .autostart
                .as_ref()
                .and_then(|change| change.schedule.clone()),
        )
        .bind(next_start_at)
        .bind(schedule.ttl_ms)
        .execute(&mut **tx)
        .await
        .map_err(|error| store::db_err("apply default schedule to workspace", error))?;
    }
    Ok(())
}

/// A supplied exclusion list must reference the caller's own workspace
/// rows. An id that resolves to nothing or to someone else's workspace
/// would otherwise be stored as an exclusion that silently excludes nothing
/// while looking intentional in the UI, so it is rejected with a per-id
/// validation error instead. Soft-deleted rows are still accepted: a saved
/// exclusion must not wedge later saves when its workspace is deleted, and
/// the bulk loop's owned-live query naturally skips those rows.
async fn validate_excluded_workspaces_tx(
    tx: &mut Transaction<'_, Postgres>,
    user_id: Uuid,
    excluded: &[Uuid],
) -> Result<(), libredev_common::Error> {
    if excluded.is_empty() {
        return Ok(());
    }
    let rows = sqlx::query("SELECT id FROM workspaces WHERE id = ANY($1) AND owner_id = $2")
        .bind(excluded)
        .bind(user_id)
        .fetch_all(&mut **tx)
        .await
        .map_err(|error| store::db_err("load excluded workspaces", error))?;
    let owned: Vec<Uuid> = rows
        .iter()
        .map(|row| {
            row.try_get("id")
                .map_err(|error| store::db_err("decode excluded workspace id", error))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let rejected: Vec<Uuid> = excluded
        .iter()
        .copied()
        .filter(|id| !owned.contains(id))
        .collect();
    let Some((first, rest)) = rejected.split_first() else {
        return Ok(());
    };
    let mut error = validation(
        "excluded_workspace_ids",
        format!("{first} is not one of your workspaces"),
    );
    for id in rest {
        error = error.with_validation(
            "excluded_workspace_ids",
            format!("{id} is not one of your workspaces"),
        );
    }
    Err(error)
}

async fn get_user_quiet_hours(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(user): Path<String>,
) -> Result<Json<QuietHoursView>, ApiError> {
    let service = WorkspaceService::from_state(&state)?;
    let user_id = lookup_schedule_user(&service.pool, &auth, &user).await?;
    if user_id == auth.user.id || auth.user.role == Role::Owner {
        // Preserve the original self-service and deployment-owner read path.
        require_scope(&auth, "read")?;
    } else {
        require_quiet_hours_delegation(&state, &auth, user_id, Action::Read).await?;
    }
    let mut tx = service
        .pool
        .begin()
        .await
        .map_err(|error| store::db_err("begin quiet hours read", error))?;
    let resolved = schedule_policy::resolve_user_quiet_hours_tx(&mut tx, user_id).await?;
    tx.rollback()
        .await
        .map_err(|error| store::db_err("rollback quiet hours read", error))?;
    Ok(Json(quiet_hours_view(resolved, Utc::now())))
}

async fn put_user_quiet_hours(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(user): Path<String>,
    body: Result<Json<UpdateQuietHoursRequest>, JsonRejection>,
) -> Result<Json<QuietHoursView>, ApiError> {
    let Json(request) = body.map_err(|error| body_error(error, "quiet hours"))?;
    let service = WorkspaceService::from_state(&state)?;
    let user_id = lookup_schedule_user(&service.pool, &auth, &user).await?;
    let delegated = user_id != auth.user.id;
    if delegated {
        require_quiet_hours_delegation(&state, &auth, user_id, Action::Update).await?;
    } else {
        // Do not replace or broaden the original self-service check with the
        // delegated-administration path.
        require_scope(&auth, "workspace:update")?;
    }
    let mut tx = service
        .pool
        .begin()
        .await
        .map_err(|error| store::db_err("begin quiet hours update", error))?;
    let resolved = schedule_policy::resolve_user_quiet_hours_tx(&mut tx, user_id).await?;
    if !resolved.user_can_set {
        return Err(libredev_common::Error::forbidden(
            "The deployment does not allow custom quiet hours schedules.",
        )
        .into());
    }
    let schedule = if request.schedule.trim().is_empty() {
        None
    } else {
        Some(DailySchedule::parse(&request.schedule)?)
    };
    let desired = schedule
        .as_ref()
        .map(|schedule| schedule.raw.clone())
        .unwrap_or_default();
    let target = sqlx::query(
        "SELECT username, quiet_hours_schedule, quiet_hours_cron
         FROM users WHERE id = $1 AND deleted_at IS NULL FOR UPDATE",
    )
    .bind(user_id)
    .fetch_one(&mut *tx)
    .await
    .map_err(|error| store::db_err("lock quiet hours target", error))?;
    let username: String = target
        .try_get("username")
        .map_err(|error| store::db_err("decode quiet hours target", error))?;
    let custom: String = target
        .try_get("quiet_hours_schedule")
        .map_err(|error| store::db_err("decode quiet hours target", error))?;
    let legacy: String = target
        .try_get("quiet_hours_cron")
        .map_err(|error| store::db_err("decode quiet hours target", error))?;
    let previous = if custom.trim().is_empty() {
        legacy
    } else {
        custom
    };
    if previous != desired {
        sqlx::query("UPDATE users SET quiet_hours_schedule = $2, updated_at = now() WHERE id = $1")
            .bind(user_id)
            .bind(&desired)
            .execute(&mut *tx)
            .await
            .map_err(|error| store::db_err("save quiet hours schedule", error))?;
        if delegated {
            // The actor remains the migration operator; the audit resource and
            // target identify the user whose settings actually changed.
            let event = AuditEvent::background(
                AuditAction::Write,
                AuditResource::new(AuditResourceType::User, user_id.to_string())
                    .with_target(username.clone()),
            )
            .with_actor(AuditUser {
                id: auth.user.id,
                username: auth.user.username.clone(),
                name: auth.user.username.clone(),
                avatar_url: String::new(),
                email: auth.user.email.clone(),
                status: format!("{:?}", auth.user.status).to_lowercase(),
            })
            .with_additional(serde_json::json!({
                "kind": "delegated_quiet_hours_update",
                "target_user_id": user_id,
                "previous_schedule": previous,
                "schedule": desired,
            }));
            crate::users::record_audit_tx(&state.audit, &mut *tx, &event).await?;
        }
    }
    let resolved = schedule_policy::resolve_user_quiet_hours_tx(&mut tx, user_id).await?;
    tx.commit()
        .await
        .map_err(|error| store::db_err("commit quiet hours update", error))?;
    Ok(Json(quiet_hours_view(resolved, Utc::now())))
}

async fn get_user_default_schedule(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(user): Path<String>,
) -> Result<Json<UserDefaultSchedule>, ApiError> {
    require_scope(&auth, "read")?;
    let service = WorkspaceService::from_state(&state)?;
    let user_id = resolve_schedule_user(&service.pool, &auth, &user).await?;
    let mut tx = service
        .pool
        .begin()
        .await
        .map_err(|error| store::db_err("begin default schedule read", error))?;
    let schedule = schedule_policy::get_user_default_schedule_tx(&mut tx, user_id).await?;
    tx.rollback()
        .await
        .map_err(|error| store::db_err("rollback default schedule read", error))?;
    Ok(Json(schedule))
}

async fn put_user_default_schedule(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(user): Path<String>,
    body: Result<Json<UpdateUserDefaultScheduleRequest>, JsonRejection>,
) -> Result<Json<UserDefaultSchedule>, ApiError> {
    let Json(request) = body.map_err(|error| body_error(error, "default workspace schedule"))?;
    require_scope(&auth, "workspace:update")?;
    let service = WorkspaceService::from_state(&state)?;
    let user_id = resolve_schedule_user(&service.pool, &auth, &user).await?;
    if user_id != auth.user.id {
        return Err(libredev_common::Error::forbidden(
            "Only the user can change their default workspace schedule.",
        )
        .into());
    }
    // Id syntax is checked before opening the transaction so a malformed
    // exclusion id answers with a field-level validation error and no
    // write, rollback, or bulk pass ever starts.
    let excluded = schedule_policy::parse_excluded_workspace_ids(&request.excluded_workspace_ids)?;
    let mut tx = service
        .pool
        .begin()
        .await
        .map_err(|error| store::db_err("begin default schedule update", error))?;
    let update = async {
        // Serialize the whole sparse read/merge/write protocol per user. The
        // advisory lock also covers two first writes, where no user_configs row
        // exists to lock. It remains held through the atomic bulk pass and is
        // released by the commit or rollback below.
        schedule_policy::lock_user_default_schedule_tx(&mut tx, user_id).await?;
        // Fields the caller omitted keep their latest stored values, so an
        // older or narrower client can never silently disable a saved bulk
        // scope or erase the exclusion list, while supplied fields (explicit
        // `false`, `[]`, `""`, and the null TTL) still replace as intended.
        let stored = schedule_policy::get_user_default_schedule_tx(&mut tx, user_id).await?;
        if let Some(excluded) = excluded.as_deref() {
            validate_excluded_workspaces_tx(&mut tx, user_id, excluded).await?;
        }
        let merged = schedule_policy::merge_user_default_schedule(&stored, &request, excluded);
        let schedule = normalize_default_schedule(&merged)?;
        schedule_policy::put_user_default_schedule_tx(&mut tx, user_id, &schedule).await?;
        apply_default_to_existing_tx(&service, &mut tx, &auth, user_id, &schedule).await?;
        Ok::<UserDefaultSchedule, libredev_common::Error>(schedule)
    }
    .await;
    let schedule = match update {
        Ok(schedule) => schedule,
        Err(error) => {
            // Roll back before answering so callers can immediately verify
            // that neither the default nor any earlier workspace update was
            // committed.
            tx.rollback().await.map_err(|rollback_error| {
                store::db_err("rollback default schedule update", rollback_error)
            })?;
            return Err(error.into());
        }
    };
    tx.commit()
        .await
        .map_err(|error| store::db_err("commit default schedule update", error))?;
    // The response is the complete post-merge document — exactly what was
    // persisted — so every client sees the bulk scope and exclusions it
    // omitted (or supplied) without a follow-up GET.
    Ok(Json(schedule))
}

async fn get_deployment_quiet_hours(
    State(state): State<AppState>,
    auth: AuthContext,
) -> Result<Json<DeploymentQuietHoursView>, ApiError> {
    require_scope(&auth, "read")?;
    let service = WorkspaceService::from_state(&state)?;
    require_deployment_action(&service.pool, &auth, Action::Read).await?;
    let mut tx = service
        .pool
        .begin()
        .await
        .map_err(|error| store::db_err("begin deployment quiet hours read", error))?;
    let (schedule, allow_custom) = schedule_policy::deployment_quiet_hours_tx(&mut tx).await?;
    tx.rollback()
        .await
        .map_err(|error| store::db_err("rollback deployment quiet hours read", error))?;
    Ok(Json(DeploymentQuietHoursView {
        raw_schedule: schedule.map(|schedule| schedule.raw).unwrap_or_default(),
        allow_custom,
    }))
}

async fn put_deployment_quiet_hours(
    State(state): State<AppState>,
    auth: AuthContext,
    body: Result<Json<UpdateDeploymentQuietHoursRequest>, JsonRejection>,
) -> Result<Json<DeploymentQuietHoursView>, ApiError> {
    let Json(request) = body.map_err(|error| body_error(error, "deployment quiet hours"))?;
    // The narrow deployment write scope and deployment-update RBAC are both
    // required; resource-restricted credentials still fail closed below.
    require_scope(&auth, "deployment:update")?;
    let service = WorkspaceService::from_state(&state)?;
    require_deployment_action(&service.pool, &auth, Action::Update).await?;
    let schedule = if request.schedule.trim().is_empty() {
        None
    } else {
        Some(DailySchedule::parse(&request.schedule)?)
    };
    let mut tx = service
        .pool
        .begin()
        .await
        .map_err(|error| store::db_err("begin deployment quiet hours update", error))?;
    for (key, value) in [
        (
            schedule_policy::DEFAULT_QUIET_HOURS_KEY,
            schedule
                .as_ref()
                .map(|schedule| schedule.raw.clone())
                .unwrap_or_default(),
        ),
        (
            schedule_policy::ALLOW_CUSTOM_QUIET_HOURS_KEY,
            if request.allow_custom {
                "true"
            } else {
                "false"
            }
            .to_owned(),
        ),
    ] {
        sqlx::query(
            "INSERT INTO settings (key, value, updated_at) VALUES ($1, $2, now())
             ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now()",
        )
        .bind(key)
        .bind(value)
        .execute(&mut *tx)
        .await
        .map_err(|error| store::db_err("save deployment quiet hours", error))?;
    }
    tx.commit()
        .await
        .map_err(|error| store::db_err("commit deployment quiet hours update", error))?;
    Ok(Json(DeploymentQuietHoursView {
        raw_schedule: schedule.map(|schedule| schedule.raw).unwrap_or_default(),
        allow_custom: request.allow_custom,
    }))
}

async fn get_template_schedule(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(template_id): Path<Uuid>,
) -> Result<Json<TemplateScheduleView>, ApiError> {
    require_scope(&auth, "read")?;
    let service = WorkspaceService::from_state(&state)?;
    let template = store::fetch_template(&service.pool, template_id)
        .await?
        .ok_or_else(libredev_common::Error::not_found)?;
    if !template_action(&service.pool, &auth, &template, Action::Read).await? {
        return Err(libredev_common::Error::not_found().into());
    }
    Ok(Json(
        template_schedule_view(&service.pool, &auth, &template).await?,
    ))
}

async fn put_template_schedule(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(template_id): Path<Uuid>,
    body: Result<Json<UpdateTemplateScheduleRequest>, JsonRejection>,
) -> Result<Json<TemplateScheduleView>, ApiError> {
    let Json(request) = body.map_err(|error| body_error(error, "template schedule"))?;
    require_scope(&auth, "template:manage")?;
    let service = WorkspaceService::from_state(&state)?;
    let template = store::fetch_template(&service.pool, template_id)
        .await?
        .ok_or_else(libredev_common::Error::not_found)?;
    if !template_action(&service.pool, &auth, &template, Action::Update).await? {
        return Err(libredev_common::Error::forbidden(
            "You do not have permission to update this template's schedule.",
        )
        .into());
    }
    validate_template_schedule(&request)?;
    let mut tx = service
        .pool
        .begin()
        .await
        .map_err(|error| store::db_err("begin template schedule update", error))?;
    sqlx::query(
        "UPDATE templates SET
             autostop_requirement_days_of_week = COALESCE($2, autostop_requirement_days_of_week),
             autostop_requirement_weeks = COALESCE($3, autostop_requirement_weeks),
             autostart_block_days_of_week = COALESCE($4, autostart_block_days_of_week),
             allow_user_autostart = COALESCE($5, allow_user_autostart),
             allow_user_autostop = COALESCE($6, allow_user_autostop),
             failure_ttl_ms = COALESCE($7, failure_ttl_ms),
             dormant_after_ms = COALESCE($8, dormant_after_ms),
             auto_delete_when_dormant_ms = COALESCE($9, auto_delete_when_dormant_ms),
             activity_bump_ms = COALESCE($10, activity_bump_ms),
             allow_user_cancel_jobs = COALESCE($11, allow_user_cancel_jobs),
             updated_at = now()
         WHERE id = $1",
    )
    .bind(template_id)
    .bind(request.autostop_requirement_days_of_week.map(i16::from))
    .bind(request.autostop_requirement_weeks)
    .bind(request.autostart_block_days_of_week.map(i16::from))
    .bind(request.allow_user_autostart)
    .bind(request.allow_user_autostop)
    .bind(request.failure_ttl_ms)
    .bind(request.dormant_after_ms)
    .bind(request.auto_delete_when_dormant_ms)
    .bind(request.activity_bump_ms)
    .bind(request.allow_user_cancel_jobs)
    .execute(&mut *tx)
    .await
    .map_err(|error| store::db_err("update template schedule", error))?;
    tx.commit()
        .await
        .map_err(|error| store::db_err("commit template schedule update", error))?;
    let template = store::fetch_template(&service.pool, template_id)
        .await?
        .ok_or_else(libredev_common::Error::not_found)?;
    Ok(Json(
        template_schedule_view(&service.pool, &auth, &template).await?,
    ))
}

pub fn routes() -> Router<AppState> {
    Router::new()
        .route(
            "/workspaces/{workspaceId}/scheduling",
            get(get_scheduling).put(put_scheduling),
        )
        .route("/workspaces/{workspaceId}/extend", post(extend_workspace))
        .route("/workspaces/{workspaceId}", patch(patch_workspace))
        .route(
            "/users/{user}/quiet-hours",
            get(get_user_quiet_hours).put(put_user_quiet_hours),
        )
        .route(
            "/users/{user}/workspace-schedule",
            get(get_user_default_schedule).put(put_user_default_schedule),
        )
        .route(
            "/deployment/quiet-hours",
            get(get_deployment_quiet_hours).put(put_deployment_quiet_hours),
        )
        .route(
            "/templates/{templateId}/schedule",
            get(get_template_schedule).put(put_template_schedule),
        )
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    fn now() -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 12, 18, 9, 30, 0).unwrap()
    }

    #[test]
    fn cron_validation_normalizes_and_computes_a_strictly_future_start() {
        let request = UpdateSchedulingRequest {
            autostart_schedule: Some(Some("  30   9 * * 1-5 ".to_owned())),
            ..Default::default()
        };
        let validated = validate_scheduling(&request, now()).expect("valid schedule");
        let change = validated.autostart.expect("autostart changed");
        assert_eq!(change.schedule.as_deref(), Some("30 9 * * 1-5"));
        assert_eq!(
            change.next_start_at,
            Some(Utc.with_ymd_and_hms(2026, 12, 21, 9, 30, 0).unwrap())
        );
    }

    #[test]
    fn null_cron_clears_and_null_ttl_disables() {
        let request = UpdateSchedulingRequest {
            autostart_schedule: Some(None),
            ttl_ms: Some(None),
            ..Default::default()
        };
        let validated = validate_scheduling(&request, now()).expect("valid disable");
        assert_eq!(
            validated.autostart,
            Some(AutostartChange {
                schedule: None,
                next_start_at: None,
            })
        );
        assert_eq!(validated.ttl_ms, Some(0));
    }

    #[test]
    fn ttl_is_truncated_to_minutes_and_bounded() {
        for valid in [MIN_TTL_MS, 90_000, MAX_TTL_MS] {
            let request = UpdateSchedulingRequest {
                ttl_ms: Some(Some(valid)),
                ..Default::default()
            };
            assert!(validate_scheduling(&request, now()).is_ok());
        }
        let truncated = validate_ttl(&Some(Some(90_000))).expect("valid TTL");
        assert_eq!(truncated, Some(MIN_TTL_MS));
        for invalid in [-1, 1, 59_999, MAX_TTL_MS + MIN_TTL_MS] {
            let request = UpdateSchedulingRequest {
                ttl_ms: Some(Some(invalid)),
                ..Default::default()
            };
            assert!(validate_scheduling(&request, now()).is_err(), "{invalid}");
        }
    }

    #[test]
    fn template_schedule_rejects_duration_overflow_without_changing_zero_semantics() {
        for field in [
            "failure_ttl_ms",
            "dormant_after_ms",
            "auto_delete_when_dormant_ms",
            "activity_bump_ms",
        ] {
            let mut request = UpdateTemplateScheduleRequest::default();
            match field {
                "failure_ttl_ms" => request.failure_ttl_ms = Some(i64::MAX),
                "dormant_after_ms" => request.dormant_after_ms = Some(i64::MAX),
                "auto_delete_when_dormant_ms" => {
                    request.auto_delete_when_dormant_ms = Some(i64::MAX);
                }
                "activity_bump_ms" => request.activity_bump_ms = Some(i64::MAX),
                _ => unreachable!("listed field"),
            }
            assert!(
                validate_template_schedule(&request).is_err(),
                "{field} accepted i64::MAX"
            );
        }

        let zero = UpdateTemplateScheduleRequest {
            failure_ttl_ms: Some(0),
            dormant_after_ms: Some(0),
            auto_delete_when_dormant_ms: Some(0),
            activity_bump_ms: Some(0),
            ..Default::default()
        };
        assert!(validate_template_schedule(&zero).is_ok());
        let maximum = UpdateTemplateScheduleRequest {
            activity_bump_ms: Some(MAX_DEADLINE_DURATION_MS),
            ..Default::default()
        };
        assert!(validate_template_schedule(&maximum).is_ok());
    }

    #[test]
    fn malformed_cron_and_impossible_dates_are_rejected() {
        for cron in ["* * * *", "60 * * * *", "*/0 * * * *", "0 0 31 2 *"] {
            let request = UpdateSchedulingRequest {
                autostart_schedule: Some(Some(cron.to_owned())),
                ..Default::default()
            };
            assert!(validate_scheduling(&request, now()).is_err(), "{cron}");
        }
    }

    #[test]
    fn omitted_fields_are_not_changes() {
        let validated = validate_scheduling(&UpdateSchedulingRequest::default(), now())
            .expect("empty merge document");
        assert!(validated.is_empty());
    }

    #[test]
    fn default_schedule_merge_normalizes_cron_and_preserves_bulk_fields() {
        let excluded = Uuid::now_v7();
        let stored = UserDefaultSchedule {
            autostart_schedule: "CRON_TZ=UTC 30 9 * * 1-5".to_owned(),
            ttl_ms: Some(7_200_000),
            apply_to_existing_workspaces: true,
            excluded_workspace_ids: vec![excluded],
        };
        // An older client PUTs only the two legacy fields (with loose cron
        // whitespace): normalization applies while the merge keeps the bulk
        // scope and exclusions in the document that gets stored.
        let request: UpdateUserDefaultScheduleRequest =
            serde_json::from_str(r#"{"autostart_schedule":"  0 10 * * *  ","ttl_ms":2700000}"#)
                .expect("older-client document");
        let merged = schedule_policy::merge_user_default_schedule(
            &stored,
            &request,
            schedule_policy::parse_excluded_workspace_ids(&request.excluded_workspace_ids)
                .expect("absent list parses as None"),
        );
        let normalized = normalize_default_schedule(&merged).expect("valid merged document");
        assert_eq!(normalized.autostart_schedule, "0 10 * * *");
        assert_eq!(normalized.ttl_ms, Some(2_700_000));
        assert!(normalized.apply_to_existing_workspaces);
        assert_eq!(normalized.excluded_workspace_ids, vec![excluded]);
    }

    #[test]
    fn malformed_exclusion_ids_are_field_validation_errors() {
        let request: UpdateUserDefaultScheduleRequest =
            serde_json::from_str(r#"{"excluded_workspace_ids":["nope"]}"#).expect("document");
        let error = schedule_policy::parse_excluded_workspace_ids(&request.excluded_workspace_ids)
            .expect_err("malformed id is rejected");
        assert!(
            error
                .validations()
                .iter()
                .all(|validation| validation.field == "excluded_workspace_ids"),
            "the error names the excluded_workspace_ids field"
        );
    }
}
