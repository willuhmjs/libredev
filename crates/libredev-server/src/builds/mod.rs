//! Workspace build API (spec 02 route catalog, spec 05 build state machine).
//!
//! Routes: `POST/GET /workspaces/{id}/builds` (start/stop/delete enqueue with
//! template-version pinning and the active-build guard), `GET /builds/{id}`
//! (with the provisioned-resources fan-out embedded),
//! `GET /builds/{id}/resources` (the same fan-out as a bare array), and
//! `GET /builds/{id}/logs` as poll-based SSE.
//!
//! The completion projection lives in [`project`]: nothing in the current
//! provisionerd store terminalizes into workspace tables, so the projector is
//! exposed as a standalone seam (called from the daemon-transport lane after
//! `complete_job`/`fail_job`, or run as a sweeper).

pub mod enqueue;
pub mod project;
pub(crate) mod store;

use std::collections::VecDeque;
use std::io::Error as IoError;
use std::time::Duration;

use axum::Json;
use axum::Router;
use axum::extract::{Extension, Path, State};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use base64::Engine as _;
use futures_util::stream;
use serde_json::json;
use sqlx::PgPool;
use tower_http::add_extension::AddExtensionLayer;
use uuid::Uuid;

use libredev_types::builds::{BuildReason, CreateBuildRequest, Transition};
use libredev_types::jobs::JobLog;
use libredev_types::resources::BuildResource;

use crate::ApiError;
use crate::AppState;
use crate::authn::AuthContext;
use crate::workspaces::{self, store as ws_store};

use store::BuildRow;

pub use project::{AgentTokenHasher, BuildProjector, PepperedAgentTokenHasher};
pub use store::{BuildView, JobView};

/// Default SSE log poll interval; the query-then-check loop is the documented
/// transport (spec 02 lists build logs as a stream; polling inside one
/// long-lived SSE response avoids a LISTEN/NOTIFY pool per viewer).
pub const DEFAULT_LOG_POLL: Duration = Duration::from_millis(500);

/// Test seam: SSE cadence rides as a request extension so tests shorten it.
#[derive(Debug, Clone, Copy)]
pub struct LogPollInterval(pub Duration);

/// Cheap-clone build control surface assembled from [`AppState`] per request.
#[derive(Clone)]
pub struct BuildService {
    pool: PgPool,
    access_url: String,
}

impl BuildService {
    #[must_use]
    pub fn new(pool: PgPool, access_url: impl Into<String>) -> Self {
        Self {
            pool,
            access_url: access_url.into(),
        }
    }

    /// # Errors
    ///
    /// Returns `UNAVAILABLE` when the server has no database attached.
    pub fn from_state(state: &AppState) -> Result<Self, ApiError> {
        let Some(pool) = state.db.clone() else {
            return Err(ApiError::from(libredev_common::Error::unavailable(
                "The build API requires a database connection.",
            )));
        };
        let access_url = state
            .config
            .access_url
            .as_ref()
            .map_or_else(String::new, std::string::ToString::to_string);
        Ok(Self::new(pool, access_url))
    }

    /// `POST /workspaces/{id}/builds` (spec 05 `wsbuilder` subset): the API
    /// enforces the active-build guard only; semantic gating (start-when-
    /// started) stays with clients and the scheduler.
    ///
    /// # Errors
    ///
    /// 400 for unsupported shapes, 404 for invisible workspaces/builds, 409
    /// while a build is active; propagates storage failures.
    pub async fn create_build(
        &self,
        auth: &AuthContext,
        workspace_id: Uuid,
        request: &CreateBuildRequest,
    ) -> Result<BuildView, libredev_common::Error> {
        match request.transition {
            Transition::Start => auth
                .require_scope("workspace:start")
                .map_err(|error| error.error)?,
            Transition::Stop | Transition::Delete => auth
                .require_scope("workspace:stop")
                .map_err(|error| error.error)?,
            Transition::Unknown => {
                return Err(libredev_common::Error::validation("Unknown transition.")
                    .with_validation("transition", "start, stop, or delete required"));
            }
        }
        if request.dry_run {
            return Err(libredev_common::Error::validation(
                "Dry runs use the template dry-run API, not workspace builds.",
            )
            .with_validation("dry_run", "unsupported here"));
        }
        if request.orphan && request.transition != Transition::Delete {
            return Err(
                libredev_common::Error::validation("orphan requires transition delete.")
                    .with_validation("orphan", "only valid with delete"),
            );
        }
        let custom_state = match request.state.as_deref() {
            Some(encoded) => base64::engine::general_purpose::STANDARD
                .decode(encoded)
                .map_err(|_| {
                    libredev_common::Error::validation("state must be standard base64.")
                        .with_validation("state", "invalid base64")
                })
                .map(Some)?,
            None => None,
        };

        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|error| libredev_common::Error::from_source("begin", Box::new(error)))?;
        let workspace = ws_store::lock_workspace_for_update(&mut tx, workspace_id)
            .await?
            .ok_or_else(libredev_common::Error::not_found)?;
        workspaces::require_workspace_access(&self.pool, auth, &workspace).await?;
        let build_number = store::next_build_number(&mut tx, workspace_id).await?;

        let pin = ws_store::latest_build_pin(&mut tx, workspace_id).await?;
        let template = ws_store::fetch_template(&self.pool, workspace.template_id)
            .await?
            .ok_or_else(libredev_common::Error::not_found)?;
        let version = if let Some(version_id) = request.template_version_id {
            ws_store::fetch_version(&self.pool, version_id)
                .await?
                .filter(|version| version.template_id == Some(template.id))
                .ok_or_else(|| {
                    libredev_common::Error::validation("Template version not found.")
                        .with_validation("template_version_id", "not found for this template")
                })?
        } else if let Some((version_id, _)) = pin.as_ref() {
            // Follow-up builds stay on the workspace's pinned version unless
            // the request explicitly moves it.
            ws_store::fetch_version(&self.pool, *version_id)
                .await?
                .ok_or_else(libredev_common::Error::not_found)?
        } else {
            let active = template.active_version_id.ok_or_else(|| {
                libredev_common::Error::validation(
                    "Workspace has no pinned version and its template has no active version.",
                )
                .with_validation("template_version_id", "required")
            })?;
            ws_store::fetch_version(&self.pool, active)
                .await?
                .ok_or_else(libredev_common::Error::not_found)?
        };
        let prior_state = match custom_state {
            Some(state) => state,
            None => pin.map_or_default(|(_, state)| state),
        };
        // Copy the daemon tagset forward from the version's import job so
        // tagged daemons keep claiming this workspace's builds.
        let tags = ws_store::import_job_state(&self.pool, version.import_job_id)
            .await?
            .map_or_else(
                || json!({}),
                |(_, tags)| match tags {
                    serde_json::Value::Object(_) => tags,
                    _ => json!({}),
                },
            );

        if request.transition == Transition::Start {
            // Spec 05: starting a dormant workspace clears `dormant_at` in
            // the same transaction as the build insert.
            ws_store::mark_workspace_started_tx(&mut tx, workspace_id).await?;
        }
        if request.orphan {
            ws_store::mark_workspace_deleting_tx(&mut tx, workspace_id).await?;
        }
        // R3.2 quota enforcement, same transaction as the build insert:
        // starts reserve budget (QUOTA_EXCEEDED rolls the whole enqueue
        // back), stops and deletes settle the active reservation and are
        // never rejected. The workspace row lock taken above is the first
        // lock in the fixed workspace-then-quota order.
        let quota_reservation = match request.transition {
            Transition::Start => Some(
                crate::quotas::enforce::enforce_start_tx(&mut tx, workspace_id, &workspace.name)
                    .await?,
            ),
            Transition::Stop | Transition::Delete => {
                crate::quotas::enforce::settle_stop_tx(&mut tx, workspace_id, &workspace.name)
                    .await?;
                None
            }
            Transition::Unknown => None, // validated away above
        };
        let enqueued = enqueue::enqueue_build_tx(
            &mut tx,
            &enqueue::NewBuild {
                workspace_id,
                workspace_name: &workspace.name,
                organization_id: workspace.organization_id,
                initiator_id: auth.user.id,
                initiator_name: &auth.user.username,
                build_number,
                transition: request.transition,
                reason: BuildReason::Initiator,
                template_id: template.id,
                template_name: &template.name,
                template_version_id: version.id,
                provisioner: &template.provisioner,
                tags,
                prior_state,
                parameters: &request.rich_parameter_values,
                access_url: &self.access_url,
                complete_now: request.orphan,
            },
        )
        .await?;
        if let Some(cost_ms) = quota_reservation {
            crate::quotas::enforce::stamp_reservation_tx(&mut tx, enqueued.build_id, cost_ms)
                .await?;
        }
        if request.orphan {
            ws_store::soft_delete_workspace_tx(&mut tx, workspace_id).await?;
        }
        tx.commit()
            .await
            .map_err(|error| libredev_common::Error::from_source("commit", Box::new(error)))?;
        let row = store::fetch_build(&self.pool, enqueued.build_id)
            .await?
            .ok_or_else(libredev_common::Error::not_found)?;
        Ok(row.to_view())
    }

    /// Loads a build and enforces read access through its workspace.
    ///
    /// # Errors
    ///
    /// 404 when missing or invisible; propagates storage failures.
    pub(crate) async fn authorized_build(
        &self,
        auth: &AuthContext,
        build_id: Uuid,
    ) -> Result<BuildRow, libredev_common::Error> {
        auth.require_scope("read").map_err(|error| error.error)?;
        let row = store::fetch_build(&self.pool, build_id)
            .await?
            .ok_or_else(libredev_common::Error::not_found)?;
        workspaces::require_build_access(
            &self.pool,
            auth,
            row.organization_id,
            row.workspace_owner_id,
        )
        .await?;
        Ok(row)
    }

    /// `GET /builds/{id}`, with the provisioned-resources fan-out attached
    /// (absent from the wire until the completion projector has written the
    /// build's resource rows).
    ///
    /// # Errors
    ///
    /// 404 when missing or invisible; propagates storage failures.
    pub async fn get_build(
        &self,
        auth: &AuthContext,
        build_id: Uuid,
    ) -> Result<BuildView, libredev_common::Error> {
        let row = self.authorized_build(auth, build_id).await?;
        let mut view = row.to_view();
        view.resources =
            store::fetch_build_resources(&self.pool, row.job_id, row.workspace_id, row.id).await?;
        Ok(view)
    }

    /// `GET /builds/{id}/resources`: bare array of the same resource objects
    /// the build view embeds (empty before projection). Same authz as
    /// `GET /builds/{id}`.
    ///
    /// # Errors
    ///
    /// 404 when missing or invisible; propagates storage failures.
    pub async fn get_build_resources(
        &self,
        auth: &AuthContext,
        build_id: Uuid,
    ) -> Result<Vec<BuildResource>, libredev_common::Error> {
        let row = self.authorized_build(auth, build_id).await?;
        store::fetch_build_resources(&self.pool, row.job_id, row.workspace_id, row.id).await
    }

    /// `GET /workspaces/{id}/builds`: newest first.
    ///
    /// # Errors
    ///
    /// 404 for invisible workspaces; propagates storage failures.
    pub async fn list_builds(
        &self,
        auth: &AuthContext,
        workspace_id: Uuid,
    ) -> Result<Vec<BuildView>, libredev_common::Error> {
        auth.require_scope("read").map_err(|error| error.error)?;
        let workspace = ws_store::fetch_workspace(&self.pool, workspace_id)
            .await?
            .ok_or_else(libredev_common::Error::not_found)?;
        workspaces::require_workspace_access(&self.pool, auth, &workspace).await?;
        Ok(store::fetch_builds_for_workspace(&self.pool, workspace_id)
            .await?
            .iter()
            .map(BuildRow::to_view)
            .collect())
    }

    /// Log page after `after`, for the SSE pump.
    ///
    /// # Errors
    ///
    /// Propagates storage failures.
    pub async fn logs(
        &self,
        job_id: Uuid,
        after: i64,
    ) -> Result<Vec<JobLog>, libredev_common::Error> {
        store::fetch_logs(&self.pool, job_id, after).await
    }
}

async fn create_build_handler(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(workspace_id): Path<Uuid>,
    Json(request): Json<CreateBuildRequest>,
) -> Result<(axum::http::StatusCode, Json<BuildView>), ApiError> {
    let service = BuildService::from_state(&state)?;
    let view = service.create_build(&auth, workspace_id, &request).await?;
    Ok((axum::http::StatusCode::CREATED, Json(view)))
}

async fn list_builds_handler(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(workspace_id): Path<Uuid>,
) -> Result<Json<Vec<BuildView>>, ApiError> {
    let service = BuildService::from_state(&state)?;
    Ok(Json(service.list_builds(&auth, workspace_id).await?))
}

async fn get_build_handler(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(build_id): Path<Uuid>,
) -> Result<Json<BuildView>, ApiError> {
    let service = BuildService::from_state(&state)?;
    Ok(Json(service.get_build(&auth, build_id).await?))
}

async fn get_build_resources_handler(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(build_id): Path<Uuid>,
) -> Result<Json<Vec<BuildResource>>, ApiError> {
    let service = BuildService::from_state(&state)?;
    Ok(Json(service.get_build_resources(&auth, build_id).await?))
}

/// `GET /builds/{id}/logs`: SSE pump over `provisioner_job_logs` polling.
/// Each line is one `data:` event carrying a `JobLog` JSON object; when the
/// job reaches a terminal state and the stream drains, one final
/// `event: terminal` with `{"status": ...}` is sent and the response ends.
async fn build_logs_handler(
    State(state): State<AppState>,
    Extension(poll): Extension<LogPollInterval>,
    auth: AuthContext,
    Path(build_id): Path<Uuid>,
) -> Result<Response, ApiError> {
    let service = BuildService::from_state(&state)?;
    let build = service.authorized_build(&auth, build_id).await?;
    Ok(logs_response(service.pool.clone(), build.job_id, poll.0))
}

fn io_error(error: impl std::fmt::Display) -> IoError {
    IoError::other(error.to_string())
}

/// Builds the SSE response; factored out so handlers and tests share it.
#[must_use]
pub fn logs_response(pool: PgPool, job_id: Uuid, interval: Duration) -> Response {
    let state = (pool, job_id, interval, 0i64, VecDeque::new(), false);
    let stream = stream::unfold(
        state,
        |(pool, job_id, interval, mut after, mut pending, finished)| async move {
            if finished {
                return None;
            }
            loop {
                if let Some(log) = pending.pop_front() {
                    let event = Event::default().json_data(log).map_err(io_error);
                    return Some((event, (pool, job_id, interval, after, pending, false)));
                }
                match store::fetch_logs(&pool, job_id, after).await {
                    Ok(rows) => {
                        if let Some(last) = rows.last() {
                            after = last.id;
                        }
                        pending = VecDeque::from(rows);
                        if !pending.is_empty() {
                            continue;
                        }
                    }
                    Err(error) => {
                        return Some((
                            Err(io_error(error.message())),
                            (pool, job_id, interval, after, pending, true),
                        ));
                    }
                }
                match store::job_is_terminal(&pool, job_id).await {
                    Ok(Some(status)) => {
                        let event = Event::default()
                            .event("terminal")
                            .json_data(json!({ "status": status.to_string() }))
                            .map_err(io_error);
                        return Some((event, (pool, job_id, interval, after, pending, true)));
                    }
                    Ok(None) => {}
                    Err(error) => {
                        return Some((
                            Err(io_error(error.message())),
                            (pool, job_id, interval, after, pending, true),
                        ));
                    }
                }
                tokio::time::sleep(interval).await;
            }
        },
    );
    Sse::new(stream)
        .keep_alive(KeepAlive::new().interval(interval).text("ping"))
        .into_response()
}

/// The build routes (paths relative to `/api/v1`).
pub fn routes() -> Router<AppState> {
    routes_with_log_poll(DEFAULT_LOG_POLL)
}

/// Variant with a custom SSE cadence; tests pass a short interval so streams
/// terminate promptly.
pub fn routes_with_log_poll(interval: Duration) -> Router<AppState> {
    Router::new()
        .route(
            "/workspaces/{workspaceId}/builds",
            post(create_build_handler).get(list_builds_handler),
        )
        .route("/builds/{buildId}", get(get_build_handler))
        .route(
            "/builds/{buildId}/resources",
            get(get_build_resources_handler),
        )
        .route("/builds/{buildId}/logs", get(build_logs_handler))
        .layer(AddExtensionLayer::new(LogPollInterval(interval)))
}
