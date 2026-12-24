//! Manual workspace dormancy control.
//!
//! The HTTP mutation deliberately reuses the scheduler's dormancy transition
//! for marking. That keeps the conditional dormancy stop build, wakeups, and
//! deleting-at calculation in one place. Clearing is an explicit lifecycle
//! update, not a start build: it clears dormancy and its auto-delete schedule
//! and records activity without requiring the owner to start the workspace.

use std::collections::BTreeMap;

use axum::Json;
use axum::Router;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::http::request::Parts;
use axum::response::{IntoResponse, Response};
use axum::routing::put;
use chrono::Utc;
use serde::Deserialize;
use serde_json::json;
use uuid::Uuid;

use crate::audit::{AuditAction, AuditDiffField, AuditEvent, AuditResource, AuditResourceType};
use crate::authn::AuthContext;
use crate::authorization::Action;
use crate::scheduler::runner;
use crate::{ApiError, AppState};

use super::store::{self, WorkspaceRow};
use super::{WorkspaceService, WorkspaceView};

/// `PUT /workspaces/{id}/dormant` body.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct UpdateWorkspaceDormancyRequest {
    dormant: bool,
}

pub(crate) enum DormancyOutcome {
    Changed(WorkspaceView),
    Unchanged,
}

fn body_error(error: JsonRejection) -> ApiError {
    ApiError::from(
        libredev_common::Error::validation(
            "Request body must be a valid workspace dormancy document.",
        )
        .with_detail(error.body_text()),
    )
}

fn snapshot(row: &WorkspaceRow) -> serde_json::Value {
    json!({
        "dormant_at": row.dormant_at,
        "deleting_at": row.deleting_at,
        "last_used_at": row.last_used_at,
        "next_start_at": row.next_start_at,
    })
}

fn dormancy_diff(before: &WorkspaceRow, after: &WorkspaceRow) -> BTreeMap<String, AuditDiffField> {
    let before = snapshot(before);
    let after = snapshot(after);
    let mut fields = BTreeMap::new();
    for name in ["dormant_at", "deleting_at", "last_used_at", "next_start_at"] {
        let old = before.get(name);
        let new = after.get(name);
        if old != new {
            fields.insert(
                name.to_owned(),
                AuditDiffField {
                    old: old.cloned(),
                    new: new.cloned(),
                    secret: false,
                },
            );
        }
    }
    fields
}

impl WorkspaceService {
    /// Apply one manual dormancy request. `Ok(Unchanged)` is the idempotent
    /// 304 path; no audit, outbox, notification, or build is written for it.
    ///
    /// # Errors
    ///
    /// Returns scope/RBAC, prebuild/deletion conflict, not-found, storage, and
    /// transactional audit failures.
    #[allow(clippy::too_many_lines)]
    pub(crate) async fn set_dormancy(
        &self,
        auth: &AuthContext,
        workspace_id: Uuid,
        dormant: bool,
        parts: &Parts,
    ) -> Result<DormancyOutcome, libredev_common::Error> {
        auth.require_scope("workspace:update")
            .map_err(|error| error.error)?;
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|error| store::db_err("begin dormancy update", error))?;
        let before = store::lock_workspace_for_update(&mut tx, workspace_id)
            .await?
            .ok_or_else(libredev_common::Error::not_found)?;
        self.require_access_for_action(auth, &before, Action::Update)
            .await?;

        // Prebuilds are owned by the reconciler, even when a request is a
        // no-op. Check this before the idempotency return just like the other
        // lifecycle mutations check their guards before writing.
        if before.is_prebuild {
            return Err(libredev_common::Error::conflict(
                "Dormancy updates are not supported for prebuilt workspaces",
            ));
        }
        if before.dormant_at.is_some() == dormant {
            return Ok(DormancyOutcome::Unchanged);
        }

        // A dormancy auto-delete timestamp is cancellable by clearing
        // dormancy, and a stale timestamp left by a manual start is also
        // recomputed on the next mark. Only an actual latest delete build is
        // not something this endpoint may revoke.
        if store::workspace_delete_in_progress_tx(&mut tx, workspace_id).await? {
            return Err(libredev_common::Error::conflict(
                "Workspace deletion is already in progress.",
            ));
        }

        let snapshot = runner::fetch_snapshot(&mut tx, workspace_id)
            .await?
            .ok_or_else(libredev_common::Error::not_found)?;
        if dormant {
            if !runner::mark_dormant_transition(
                &mut tx,
                &self.pool,
                &snapshot,
                Utc::now(),
                &self.access_url,
                self.parameter_keyring.clone(),
            )
            .await?
            {
                return Err(libredev_common::Error::not_found());
            }
        } else {
            if !store::update_workspace_dormancy_tx(&mut tx, workspace_id, false, Utc::now())
                .await?
            {
                return Err(libredev_common::Error::not_found());
            }
            crate::realtime::wake::workspace_in_tx(
                &mut tx,
                before.owner_id,
                &crate::realtime::wake::workspace_status(workspace_id),
            )
            .await?;
        }

        let after = store::lock_workspace_for_update(&mut tx, workspace_id)
            .await?
            .ok_or_else(libredev_common::Error::not_found)?;
        let event = AuditEvent::from_auth(
            parts,
            auth,
            AuditAction::Write,
            AuditResource::new(AuditResourceType::Workspace, workspace_id.to_string())
                .with_target(before.name.clone()),
        )
        .with_organization(before.organization_id)
        .with_diff_map(dormancy_diff(&before, &after))
        .with_additional(json!({
            "kind": "dormancy",
            "dormant": dormant,
        }));

        // The audit row and, when configured, its export outbox row commit or
        // roll back with the workspace update and any conditional stop build.
        let mut transactional_audit = true;
        if let Some(recorder) = &self.audit {
            transactional_audit = recorder
                .record_tx_or_record(&mut tx, &event)
                .await
                .map_err(|error| {
                    libredev_common::Error::from_source("workspace dormancy audit", Box::new(error))
                })?;
        }
        tx.commit()
            .await
            .map_err(|error| store::db_err("commit dormancy update", error))?;
        if transactional_audit && let Some(recorder) = &self.audit {
            // A fallback already exported through `record`; only a joined
            // transaction needs the ordinary post-commit export hook.
            recorder.export_after_commit(&event).await;
        }

        // Notification is deliberately post-commit and best-effort, matching
        // the other lifecycle hooks. Only another user's explicit mark notifies
        // the owner; clearing and self-marks stay silent.
        if dormant && auth.user.id != before.owner_id {
            crate::notify::record(
                &self.pool,
                crate::notify::NotifyEvent::WorkspaceDormant {
                    workspace_id,
                    initiator_username: &auth.user.username,
                    deleting_at: after.deleting_at,
                },
            )
            .await;
        }
        let mut view = self.view(workspace_id, auth.user.id).await?;
        // The mutation just passed both the token-scope and Update RBAC gates,
        // so the mutation response can carry the same caller-specific hint as
        // GET without requiring a second read-scope check.
        view.can_update = Some(true);
        Ok(DormancyOutcome::Changed(view))
    }
}

async fn put_dormant(
    State(state): State<AppState>,
    auth: AuthContext,
    parts: Parts,
    Path(workspace_id): Path<Uuid>,
    body: Result<Json<UpdateWorkspaceDormancyRequest>, JsonRejection>,
) -> Result<Response, ApiError> {
    let Json(request) = body.map_err(body_error)?;
    // Scope denial is answered before service availability, as on the other
    // workspace mutation routes.
    auth.require_scope("workspace:update")?;
    let service = WorkspaceService::from_state(&state)?;
    match service
        .set_dormancy(&auth, workspace_id, request.dormant, &parts)
        .await?
    {
        DormancyOutcome::Changed(view) => Ok((StatusCode::OK, Json(view)).into_response()),
        DormancyOutcome::Unchanged => Ok(StatusCode::NOT_MODIFIED.into_response()),
    }
}

/// The dormant routes, merged into [`super::routes`].
pub fn routes() -> Router<AppState> {
    Router::new().route("/workspaces/{workspaceId}/dormant", put(put_dormant))
}
