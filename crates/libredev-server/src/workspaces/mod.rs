//! Workspace control-plane API (spec 02 route catalog, spec 05 lifecycle).
//!
//! Routes: create (`POST /workspaces`, which atomically enqueues the
//! `build_number=1` start build), list (`GET /workspaces`, a spec-16 cursor
//! `Page` envelope with `limit`/`after`/`owner`/`name` filters) and get with
//! the latest build joined, and delete (which enqueues a stop-then-delete
//! flow: a delete build, or an immediate orphan delete). Starting/stopping
//! builds is mounted by [`crate::builds`].
//!
//! Services are plain structs built from the request state; with no database
//! attached they answer the crate's honest 503 shape. Handlers authenticate
//! through [`AuthContext`] (mounted as a request extension by the API router)
//! and authorize with token scopes plus organization membership; the
//! organization-wide visibility rules from spec 05 (sharing, ACLs, prebuilds)
//! are deferred with those tables.

pub mod store;

use std::sync::Arc;

use axum::Json;
use axum::Router;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use chrono::{DateTime, Utc};
use serde::Serialize;
use serde_json::json;
use sqlx::PgPool;
use uuid::Uuid;

use libredev_types::Page;
use libredev_types::builds::{Transition, WorkspaceStatus};
use libredev_types::common::UserRef;
use libredev_types::jobs::JobStatus;
use libredev_types::workspaces::CreateWorkspaceRequest;

use crate::authn::AuthContext;
use crate::authn::store::Role;
use crate::builds::BuildView;
use crate::builds::store as build_store;
use crate::{ApiError, AppState};

use store::{VersionRow, WorkspaceRow};

/// Pure status derivation over the spec 05 transition/job-status table. The
/// workspace status is never stored.
#[must_use]
pub fn convert_workspace_status(status: JobStatus, transition: Transition) -> WorkspaceStatus {
    match status {
        JobStatus::Pending => WorkspaceStatus::Pending,
        JobStatus::Running => match transition {
            Transition::Start => WorkspaceStatus::Starting,
            Transition::Stop => WorkspaceStatus::Stopping,
            Transition::Delete => WorkspaceStatus::Deleting,
            Transition::Unknown => WorkspaceStatus::Failed,
        },
        JobStatus::Succeeded => match transition {
            Transition::Start => WorkspaceStatus::Running,
            Transition::Stop => WorkspaceStatus::Stopped,
            Transition::Delete => WorkspaceStatus::Deleted,
            Transition::Unknown => WorkspaceStatus::Failed,
        },
        JobStatus::Failed | JobStatus::Unknown => WorkspaceStatus::Failed,
        JobStatus::Canceling => WorkspaceStatus::Canceling,
        JobStatus::Canceled => WorkspaceStatus::Canceled,
    }
}

/// Wire view of a workspace with its latest build and derived status (subset
/// of spec 16 `Workspace`: health, outdated, shared-with, and next-build
/// availability are deferred with the scheduler lane).
#[derive(Debug, Clone, Serialize)]
pub struct WorkspaceView {
    pub id: Uuid,
    pub name: String,
    pub organization_id: Uuid,
    pub owner: UserRef,
    pub template_id: Uuid,
    pub template_name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub autostart_schedule: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ttl_ms: Option<i64>,
    pub last_used_at: DateTime<Utc>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_start_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dormant_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub deleting_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    /// True while this is an unclaimed prebuild pool member.
    pub is_prebuild: bool,
    pub status: WorkspaceStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub latest_build: Option<BuildView>,
}

fn workspace_view(row: WorkspaceRow, latest: Option<BuildView>) -> WorkspaceView {
    let status = latest.as_ref().map_or(WorkspaceStatus::Pending, |build| {
        convert_workspace_status(build.job.status, build.transition)
    });
    WorkspaceView {
        id: row.id,
        name: row.name,
        organization_id: row.organization_id,
        owner: UserRef {
            id: row.owner_id,
            username: row.owner_username,
            name: row.owner_name,
            avatar_url: row.owner_avatar_url,
        },
        template_id: row.template_id,
        template_name: row.template_name,
        autostart_schedule: row.autostart_cron,
        ttl_ms: row.auto_stop_ttl_ms,
        last_used_at: row.last_used_at,
        next_start_at: row.next_start_at,
        dormant_at: row.dormant_at,
        deleting_at: row.deleting_at,
        created_at: row.created_at,
        updated_at: row.updated_at,
        is_prebuild: row.is_prebuild,
        status,
        latest_build: latest,
    }
}

/// Validates the workspace name against `^[a-z][a-z0-9-]{0,63}$`, the shape
/// the `(owner_id, lower(name))` unique index assumes.
pub(crate) fn validate_workspace_name(name: &str) -> Result<(), libredev_common::Error> {
    let valid = !name.is_empty()
        && name.len() <= 64
        && name.starts_with(|c: char| c.is_ascii_lowercase())
        && name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-');
    if valid {
        Ok(())
    } else {
        Err(libredev_common::Error::validation(
            "Workspace name must start with a lowercase letter and contain only \
             lowercase letters, digits, and dashes (max 64 characters).",
        )
        .with_validation("name", "invalid workspace name"))
    }
}

/// Validates the create-request shape (name pattern, TTL sign) before any
/// storage access, so callers get deterministic 400s even on an unwired
/// server. Presets are accepted (R4.1): a create naming a preset first
/// attempts a prebuild claim and cold-builds the preset's defaults
/// otherwise.
///
/// # Errors
///
/// Returns a validation error describing the first offending field.
pub fn validate_create_request(
    request: &CreateWorkspaceRequest,
) -> Result<(), libredev_common::Error> {
    validate_workspace_name(&request.name)?;
    if request.ttl_ms.is_some_and(|ttl| ttl < 0) {
        return Err(
            libredev_common::Error::validation("ttl_ms must not be negative.")
                .with_validation("ttl_ms", "ttl_ms must not be negative"),
        );
    }
    Ok(())
}

/// The workspace control surface. Cheap to clone; handlers construct it from
/// [`AppState`] per request.
#[derive(Clone)]
pub struct WorkspaceService {
    pool: PgPool,
    access_url: Arc<str>,
}

impl WorkspaceService {
    #[must_use]
    pub fn new(pool: PgPool, access_url: impl Into<String>) -> Self {
        Self {
            pool,
            access_url: Arc::from(access_url.into()),
        }
    }

    /// Builds the service from the shared state; answers 503 when the server
    /// is running without a database.
    ///
    /// # Errors
    ///
    /// Returns `UNAVAILABLE` when no pool is attached.
    pub fn from_state(state: &AppState) -> Result<Self, ApiError> {
        let Some(pool) = state.db.clone() else {
            return Err(ApiError::from(libredev_common::Error::unavailable(
                "The workspace API requires a database connection.",
            )));
        };
        let access_url = state
            .config
            .access_url
            .as_ref()
            .map_or_else(String::new, std::string::ToString::to_string);
        Ok(Self::new(pool, access_url))
    }

    /// `POST /workspaces`: validates, inserts the workspace, and enqueues the
    /// first start build in the same transaction (spec 05 create path).
    ///
    /// # Errors
    ///
    /// Propagates validation (400), not-found (404), forbidden (403),
    /// conflict (409), and storage (500) failures.
    pub async fn create(
        &self,
        auth: &AuthContext,
        request: CreateWorkspaceRequest,
    ) -> Result<WorkspaceView, libredev_common::Error> {
        validate_create_request(&request)?;
        auth.require_scope("workspace:create")
            .map_err(|error| error.error)?;

        let template = store::fetch_template(&self.pool, request.template_id)
            .await?
            .ok_or_else(libredev_common::Error::not_found)?;
        if auth.user.role != Role::Owner
            && !store::is_org_member(&self.pool, auth.user.id, template.organization_id).await?
        {
            // Do not disclose templates outside the caller's organization.
            return Err(libredev_common::Error::not_found());
        }

        let version = self
            .resolve_version(request.template_version_id, &template)
            .await?;
        let (_, tags) = self.import_gate(&version).await?;

        if store::workspace_name_taken(&self.pool, auth.user.id, &request.name).await? {
            return Err(libredev_common::Error::conflict(
                "A workspace with this name already exists.",
            )
            .with_validation("name", "already taken"));
        }

        // R4.1 prebuild claim insertion point: a create naming a preset
        // first looks for a matching warm member. A successful claim
        // rewrote an existing member into this user's workspace (one
        // transaction: ownership, quota, claim build), so return that
        // workspace instead of creating one. Every mismatch or miss answers
        // `Ok(None)` and falls through to the cold create below.
        if let Some(preset_id) = request.preset_id {
            let claim_request = crate::prebuilds::claim::ClaimRequest {
                template_id: template.id,
                preset_id: Some(preset_id),
                name: request.name.clone(),
                parameters: &request.parameters,
            };
            let claimed = crate::prebuilds::claim::try_claim(
                &self.pool,
                &self.access_url,
                auth.user.id,
                &auth.user.username,
                auth.user.role == Role::Owner,
                &claim_request,
            )
            .await?;
            if let crate::prebuilds::claim::Claimed::Yes(outcome) = claimed {
                tracing::info!(
                    workspace_id = %outcome.workspace_id,
                    user_id = %auth.user.id,
                    "workspace create claimed a prebuild member"
                );
                crate::notify::record(
                    &self.pool,
                    crate::notify::NotifyEvent::WorkspaceCreated {
                        user_id: auth.user.id,
                        workspace_id: outcome.workspace_id,
                        workspace_name: &outcome.workspace_name,
                        template_name: &template.name,
                    },
                )
                .await;
                return self.view(outcome.workspace_id).await;
            }
        }

        let workspace_id = Uuid::now_v7();
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|error| libredev_common::Error::from_source("begin", Box::new(error)))?;
        store::insert_workspace_tx(
            &mut tx,
            workspace_id,
            template.organization_id,
            auth.user.id,
            template.id,
            &request.name,
            request.autostart_schedule.as_deref(),
            request.ttl_ms,
            request.preset_id,
        )
        .await?;
        // R3.2: the create path's first start build is quota-governed like
        // any other start. The workspace row this transaction just inserted
        // is its first lock, so the workspace-then-quota order holds.
        let quota_reservation =
            crate::quotas::enforce::enforce_start_tx(&mut tx, workspace_id, &request.name).await?;
        let enqueued = crate::builds::enqueue::enqueue_build_tx(
            &mut tx,
            &crate::builds::enqueue::NewBuild {
                workspace_id,
                workspace_name: &request.name,
                organization_id: template.organization_id,
                initiator_id: auth.user.id,
                initiator_name: &auth.user.username,
                build_number: 1,
                transition: Transition::Start,
                reason: libredev_types::builds::BuildReason::Initiator,
                template_id: template.id,
                template_name: &template.name,
                template_version_id: version.id,
                provisioner: &template.provisioner,
                tags,
                prior_state: Vec::new(),
                parameters: &request.parameters,
                access_url: &self.access_url,
                complete_now: false,
            },
        )
        .await?;
        // The create path's first build is a start; enforce returns the
        // reserved cost (0 when exempt or unforecastable, which stamp skips).
        crate::quotas::enforce::stamp_reservation_tx(&mut tx, enqueued.build_id, quota_reservation)
            .await?;
        tx.commit()
            .await
            .map_err(|error| libredev_common::Error::from_source("commit", Box::new(error)))?;
        tracing::info!(
            workspace_id = %workspace_id,
            build_id = %enqueued.build_id,
            job_id = %enqueued.job_id,
            "workspace created with first start build"
        );
        crate::notify::record(
            &self.pool,
            crate::notify::NotifyEvent::WorkspaceCreated {
                user_id: auth.user.id,
                workspace_id,
                workspace_name: &request.name,
                template_name: &template.name,
            },
        )
        .await;
        self.view(workspace_id).await
    }

    /// Resolves the version to build from: the explicit request version (must
    /// belong to the template), else the template's active version.
    async fn resolve_version(
        &self,
        requested: Option<Uuid>,
        template: &store::TemplateRow,
    ) -> Result<VersionRow, libredev_common::Error> {
        if let Some(version_id) = requested {
            let version = store::fetch_version(&self.pool, version_id)
                .await?
                .filter(|version| version.template_id == Some(template.id))
                .ok_or_else(|| {
                    libredev_common::Error::validation("Template version not found.")
                        .with_validation("template_version_id", "not found for this template")
                })?;
            Ok(version)
        } else {
            let active = template.active_version_id.ok_or_else(|| {
                libredev_common::Error::validation(
                    "Template has no active version; pass template_version_id.",
                )
                .with_validation("template_version_id", "template has no active version")
            })?;
            store::fetch_version(&self.pool, active)
                .await?
                .ok_or_else(libredev_common::Error::not_found)
        }
    }

    /// Spec 05 create preflight: the version's import job must already have
    /// succeeded. Also returns the tagset to copy onto the build job.
    async fn import_gate(
        &self,
        version: &VersionRow,
    ) -> Result<(String, serde_json::Value), libredev_common::Error> {
        let (status, tags) = store::import_job_state(&self.pool, version.import_job_id)
            .await?
            .unwrap_or_else(|| ("unknown".to_owned(), json!({})));
        if status != "succeeded" {
            return Err(libredev_common::Error::conflict(format!(
                "Template version {} is not ready (import job status: {status}).",
                version.name
            ))
            .with_validation("template_version_id", "import job is not finished"));
        }
        let tags = match tags {
            serde_json::Value::Object(_) => tags,
            _ => json!({}),
        };
        Ok((status, tags))
    }

    /// Assembles the wire view: workspace row plus latest build.
    ///
    /// # Errors
    ///
    /// Propagates storage failures; 404 for a missing workspace is the
    /// caller's mapping (this returns the not-found error).
    pub async fn view(&self, workspace_id: Uuid) -> Result<WorkspaceView, libredev_common::Error> {
        let row = store::fetch_workspace(&self.pool, workspace_id)
            .await?
            .ok_or_else(libredev_common::Error::not_found)?;
        let latest = build_store::latest_build_for_workspace(&self.pool, workspace_id)
            .await?
            .map(|build| build.to_view());
        let latest = match latest {
            Some(mut build) => {
                // The terminal page (and Coder-parity v3 contract) reads
                // agents off `latest_build.resources`; the fan-out rides
                // every workspace view.
                build.resources = build_store::fetch_build_resources(
                    &self.pool,
                    build.job.id,
                    workspace_id,
                    build.id,
                )
                .await?;
                Some(build)
            }
            None => None,
        };
        Ok(workspace_view(row, latest))
    }

    /// `GET /workspaces`: cursor page of the caller's own live workspaces
    /// with latest builds (spec 16 section 2.1 `Page` envelope). The list
    /// only ever answers within the caller's own visibility scope, so an
    /// `owner` naming someone else yields an empty page, never their rows.
    ///
    /// # Errors
    ///
    /// Propagates storage and authorization failures.
    pub(crate) async fn list(
        &self,
        auth: &AuthContext,
        filters: WorkspaceListFilters,
    ) -> Result<Page<WorkspaceView>, libredev_common::Error> {
        auth.require_scope("read").map_err(|error| error.error)?;
        let page = store::list_workspaces_page(
            &self.pool,
            auth.user.id,
            filters.owner.as_deref(),
            filters.name.as_deref(),
            filters.after,
            filters.limit,
        )
        .await?;
        let ids: Vec<Uuid> = page.workspaces.iter().map(|row| row.id).collect();
        let mut builds: Vec<BuildView> =
            build_store::latest_builds_for_workspaces(&self.pool, &ids)
                .await?
                .iter()
                .map(build_store::BuildRow::to_view)
                .collect();
        for build in &mut builds {
            // Same resources fan-out as `view`: list consumers resolve
            // agents without a per-build follow-up (by-name lookups are
            // exactly one list call).
            build.resources = build_store::fetch_build_resources(
                &self.pool,
                build.job.id,
                build.workspace_id,
                build.id,
            )
            .await?;
        }
        let items = page
            .workspaces
            .into_iter()
            .map(|row| {
                let latest = builds
                    .iter()
                    .find(|build| build.workspace_id == row.id)
                    .cloned();
                workspace_view(row.clone(), latest)
            })
            .collect();
        Ok(Page {
            items,
            next_cursor: page.next_cursor.map(|cursor| cursor.encode()),
        })
    }

    /// `GET /workspaces/{id}` with access enforcement.
    ///
    /// # Errors
    ///
    /// 404 when missing, soft-deleted, or outside the caller's organization;
    /// propagates storage failures.
    pub async fn get(
        &self,
        auth: &AuthContext,
        workspace_id: Uuid,
    ) -> Result<WorkspaceView, libredev_common::Error> {
        auth.require_scope("read").map_err(|error| error.error)?;
        self.require_access(auth, workspace_id).await?;
        self.view(workspace_id).await
    }

    /// Loads a live workspace or 404s. Shared by get/delete/build enqueue.
    pub(crate) async fn require_access(
        &self,
        auth: &AuthContext,
        workspace_id: Uuid,
    ) -> Result<WorkspaceRow, libredev_common::Error> {
        let row = store::fetch_workspace(&self.pool, workspace_id)
            .await?
            .ok_or_else(libredev_common::Error::not_found)?;
        self.require_access_for(auth, &row).await?;
        Ok(row)
    }

    /// Owner, organization member, or deployment owner (admin bypass).
    pub(crate) async fn require_access_for(
        &self,
        auth: &AuthContext,
        row: &WorkspaceRow,
    ) -> Result<(), libredev_common::Error> {
        require_workspace_access(&self.pool, auth, row).await
    }

    /// `DELETE /workspaces/{id}`: enqueues a delete build, or for `orphan`
    /// completes one immediately and soft-deletes without touching cloud
    /// resources.
    ///
    /// # Errors
    ///
    /// 409 while a build is active or deletion is already running; 404 for
    /// missing workspaces; propagates storage failures.
    pub async fn delete(
        &self,
        auth: &AuthContext,
        workspace_id: Uuid,
        orphan: bool,
    ) -> Result<(), libredev_common::Error> {
        auth.require_scope("workspace:stop")
            .map_err(|error| error.error)?;
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|error| libredev_common::Error::from_source("begin", Box::new(error)))?;
        let workspace = store::lock_workspace_for_update(&mut tx, workspace_id)
            .await?
            .ok_or_else(libredev_common::Error::not_found)?;
        self.require_access_for(auth, &workspace).await?;
        if workspace.deleting_at.is_some() {
            return Err(libredev_common::Error::conflict(
                "Workspace deletion is already in progress.",
            ));
        }
        let build_number = build_store::next_build_number(&mut tx, workspace_id).await?;
        let (version_id, prior_state) =
            if let Some(pin) = store::latest_build_pin(&mut tx, workspace_id).await? {
                pin
            } else {
                let template = store::fetch_template(&self.pool, workspace.template_id)
                    .await?
                    .ok_or_else(libredev_common::Error::not_found)?;
                let active = template.active_version_id.ok_or_else(|| {
                    libredev_common::Error::conflict(
                        "Workspace has no builds and its template has no active version.",
                    )
                })?;
                (active, Vec::new())
            };
        let template = store::fetch_template(&self.pool, workspace.template_id)
            .await?
            .ok_or_else(libredev_common::Error::not_found)?;
        let version = store::fetch_version(&self.pool, version_id)
            .await?
            .ok_or_else(libredev_common::Error::not_found)?;
        let (_, tags) = self.import_gate(&version).await?;
        store::mark_workspace_deleting_tx(&mut tx, workspace_id).await?;
        // R3.2: a delete settles the workspace's active reservation to
        // actual uptime (stop-side quota accounting); it is never rejected
        // for budget reasons.
        crate::quotas::enforce::settle_stop_tx(&mut tx, workspace_id, &workspace.name).await?;
        crate::builds::enqueue::enqueue_build_tx(
            &mut tx,
            &crate::builds::enqueue::NewBuild {
                workspace_id,
                workspace_name: &workspace.name,
                organization_id: workspace.organization_id,
                initiator_id: auth.user.id,
                initiator_name: &auth.user.username,
                build_number,
                transition: Transition::Delete,
                reason: libredev_types::builds::BuildReason::Initiator,
                template_id: template.id,
                template_name: &template.name,
                template_version_id: version.id,
                provisioner: &template.provisioner,
                tags,
                prior_state,
                parameters: &[],
                access_url: &self.access_url,
                complete_now: orphan,
            },
        )
        .await?;
        if orphan {
            store::soft_delete_workspace_tx(&mut tx, workspace_id).await?;
        }
        tx.commit()
            .await
            .map_err(|error| libredev_common::Error::from_source("commit", Box::new(error)))?;
        Ok(())
    }
}

/// Owner, organization member, or deployment owner (admin bypass); hides
/// workspaces outside the caller's reach behind 404.
pub(crate) async fn require_workspace_access(
    pool: &PgPool,
    auth: &AuthContext,
    row: &WorkspaceRow,
) -> Result<(), libredev_common::Error> {
    if row.owner_id == auth.user.id || auth.user.role == Role::Owner {
        return Ok(());
    }
    if store::is_org_member(pool, auth.user.id, row.organization_id).await? {
        return Ok(());
    }
    Err(libredev_common::Error::not_found())
}

/// `GET /builds/{id}` authorization reuses the workspace access rule from a
/// build row's organization and owner ids.
pub(crate) async fn require_build_access(
    pool: &PgPool,
    auth: &AuthContext,
    organization_id: Uuid,
    workspace_owner_id: Uuid,
) -> Result<(), libredev_common::Error> {
    if workspace_owner_id == auth.user.id || auth.user.role == Role::Owner {
        return Ok(());
    }
    if store::is_org_member(pool, auth.user.id, organization_id).await? {
        return Ok(());
    }
    Err(libredev_common::Error::not_found())
}

#[derive(Debug, serde::Deserialize)]
pub struct DeleteQuery {
    #[serde(default)]
    pub orphan: Option<bool>,
}

/// Default page size for `GET /workspaces` (spec 16 section 2.1).
const DEFAULT_LIST_LIMIT: i64 = 50;
/// Maximum page size for `GET /workspaces` (spec 16 section 2.1).
const MAX_LIST_LIMIT: i64 = 255;

/// Query parameters for `GET /workspaces`. Fields stay raw strings so every
/// rejection is a spec-17 validation envelope naming the offending field
/// (the backfilled users list uses the same idiom).
#[derive(Debug, serde::Deserialize)]
pub struct ListWorkspacesQuery {
    /// Page size, `1..=255`; default 50.
    pub limit: Option<String>,
    /// Opaque keyset cursor from a previous `next_cursor`.
    pub after: Option<String>,
    /// Exact owner username; `me` selects the caller.
    pub owner: Option<String>,
    /// Exact workspace name, scoped to the owner when both are given.
    pub name: Option<String>,
}

/// Validated `GET /workspaces` filters (spec 02 route map).
pub(crate) struct WorkspaceListFilters {
    pub(crate) limit: i64,
    pub(crate) after: Option<store::WorkspaceCursor>,
    /// Exact-match owner username with `me` already resolved to the caller.
    pub(crate) owner: Option<String>,
    pub(crate) name: Option<String>,
}

/// Validation failure naming the offending query field (spec 17 section 2.1).
fn query_validation(field: &str, detail: impl Into<String>) -> libredev_common::Error {
    libredev_common::Error::validation("Invalid workspace list query parameters.")
        .with_validation(field, detail)
}

impl ListWorkspacesQuery {
    /// Parses and validates the raw query parameters. The owner filter only
    /// narrows the caller's own visibility scope; it never widens it.
    ///
    /// # Errors
    ///
    /// Returns `VALIDATION_FAILED` naming the first offending field.
    pub(crate) fn parse(
        self,
        caller_username: &str,
    ) -> Result<WorkspaceListFilters, libredev_common::Error> {
        let limit = match self
            .limit
            .as_deref()
            .map(str::trim)
            .filter(|raw| !raw.is_empty())
        {
            Some(raw) => {
                let parsed = raw
                    .parse::<i64>()
                    .map_err(|_| query_validation("limit", "expected an integer"))?;
                if !(1..=MAX_LIST_LIMIT).contains(&parsed) {
                    return Err(query_validation(
                        "limit",
                        format!("must be between 1 and {MAX_LIST_LIMIT}"),
                    ));
                }
                parsed
            }
            None => DEFAULT_LIST_LIMIT,
        };
        let after = match self
            .after
            .as_deref()
            .map(str::trim)
            .filter(|raw| !raw.is_empty())
        {
            Some(raw) => Some(
                store::WorkspaceCursor::decode(raw)
                    .ok_or_else(|| query_validation("after", "expected a cursor token"))?,
            ),
            None => None,
        };
        let owner = self
            .owner
            .as_deref()
            .map(str::trim)
            .filter(|raw| !raw.is_empty())
            .map(|raw| {
                if raw == "me" {
                    caller_username.to_owned()
                } else {
                    raw.to_owned()
                }
            });
        let name = self
            .name
            .as_deref()
            .map(str::trim)
            .filter(|raw| !raw.is_empty())
            .map(str::to_owned);
        Ok(WorkspaceListFilters {
            limit,
            after,
            owner,
            name,
        })
    }
}

async fn create_workspace(
    State(state): State<AppState>,
    auth: AuthContext,
    body: Result<Json<CreateWorkspaceRequest>, JsonRejection>,
) -> Result<(StatusCode, Json<WorkspaceView>), ApiError> {
    let Json(request) = body.map_err(|error| {
        ApiError::from(
            libredev_common::Error::validation(
                "Request body must be a valid workspace creation document.",
            )
            .with_detail(error.body_text()),
        )
    })?;
    // Scope denial outranks service availability: an under-scoped token
    // gets the honest 403 whether or not a database is attached.
    auth.require_scope("workspace:create")
        .map_err(|error| error.error)?;
    validate_create_request(&request)?;
    let service = WorkspaceService::from_state(&state)?;
    let view = service.create(&auth, request).await?;
    Ok((StatusCode::CREATED, Json(view)))
}

async fn list_workspaces(
    State(state): State<AppState>,
    auth: AuthContext,
    Query(query): Query<ListWorkspacesQuery>,
) -> Result<Json<Page<WorkspaceView>>, ApiError> {
    // Malformed query parameters answer 400 whether or not a database is
    // attached; the scope check still rides the service like before.
    let filters = query.parse(&auth.user.username)?;
    let service = WorkspaceService::from_state(&state)?;
    Ok(Json(service.list(&auth, filters).await?))
}

async fn get_workspace(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(workspace_id): Path<Uuid>,
) -> Result<Json<WorkspaceView>, ApiError> {
    let service = WorkspaceService::from_state(&state)?;
    Ok(Json(service.get(&auth, workspace_id).await?))
}

async fn delete_workspace(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(workspace_id): Path<Uuid>,
    Query(query): Query<DeleteQuery>,
) -> Result<StatusCode, ApiError> {
    let service = WorkspaceService::from_state(&state)?;
    service
        .delete(&auth, workspace_id, query.orphan.unwrap_or(false))
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// The workspace routes (paths relative to `/api/v1`), ready to merge into
/// the API router at the router.rs `workspaces_routes` mount point.
pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/workspaces", post(create_workspace).get(list_workspaces))
        .route(
            "/workspaces/{workspaceId}",
            get(get_workspace).delete(delete_workspace),
        )
}
