//! Core provisioner-plane administration API: daemon inventory and
//! provisioner-job list/filter/details/cancel.
//!
//! This is the read/manage surface over the tables the daemon plane already
//! owns (`provisioners`, `provisioner_jobs`): the registry rows written by
//! [`crate::provisionerd_host`] sessions and the queue rows written by
//! `builds::enqueue` / `PgStore::enqueue_job`. Cancellation goes through the
//! same cooperative [`libredev_provisionerd::store::DbStore::cancel_job`]
//! primitive the build and template-version cancels use, so a claimed job
//! keeps running until its daemon observes the cancel and reports terminal.
//!
//! Scope boundary: this module ships Core inventory/jobs/cancel plus the
//! self-hosted scoped provisioner-key CRUD (`provisioners/keys.rs`): org-
//! scoped keys with fixed tag restrictions, hashed-only storage, one-time
//! secret display, and audit trail. The job-log streaming surface stays
//! unmounted (log-plane lane), and the route-contract tests pin that.
//!
//! Authorization (spec 03 funnel, `Authorizer`, which also requires a
//! resolved user session):
//!
//! - `GET /provisioners` answers rows whose organization the caller can
//!   read (the same per-row `read organization` decision as
//!   `GET /organizations`); an explicit `organization_id` the caller cannot
//!   read is an explicit 403.
//! - Job rows are gated per row on `read provisioner_job` inside the owning
//!   organization; detail/cancel of an invisible job answers 404 (existence
//!   is not disclosed outside the grant), and a visible job the caller may
//!   read but not cancel answers 403.

pub mod daemons;
pub mod jobs;
pub mod keys;

use axum::{
    Router,
    routing::{get, post},
};

use crate::{ApiError, AppState};

/// The provisioner administration routes (paths relative to `/api/v1`).
/// Merged by `router.rs::api_router_with_auth`.
pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/provisioners", get(daemons::list))
        .route("/provisioner-jobs", get(jobs::list))
        .route("/provisioner-jobs/{job}", get(jobs::detail))
        .route(
            "/provisioner-jobs/{job}/cancel",
            post(jobs::cancel).patch(jobs::cancel),
        )
}

/// The scoped provisioner-key CRUD routes (paths relative to `/api/v1`).
/// A separate function so the OpenAPI inventory manifest can classify this
/// freshly mounted surface on its own: the committed snapshot predates it
/// and awaits the surface lane's `xtask openapi --write` regeneration
/// (same staging as `workspaces/sharing.rs`). Merged by
/// `router.rs::api_router_with_auth` alongside [`routes`].
pub fn key_routes() -> Router<AppState> {
    Router::new()
        .route("/provisioners/keys", get(keys::list).post(keys::create))
        .route(
            "/provisioners/keys/{key}",
            get(keys::detail).delete(keys::remove),
        )
}

/// The canonical `UNAVAILABLE` envelope when the deployment database is not
/// connected, mirroring `crate::backfill::pool`.
pub(crate) fn pool(state: &AppState) -> Result<&sqlx::PgPool, ApiError> {
    state.db.as_ref().ok_or_else(|| {
        ApiError::from(libredev_common::Error::unavailable(
            "The database is not connected.",
        ))
    })
}

pub(crate) fn internal(context: &str, error: &sqlx::Error) -> ApiError {
    tracing::warn!(%error, context, "provisioner administration query failed");
    ApiError::from(
        libredev_common::Error::internal("The request could not be completed.")
            .with_detail(format!("{context}: {error}")),
    )
}

pub(crate) fn validation(field: &str, detail: impl Into<String>) -> ApiError {
    ApiError::from(
        libredev_common::Error::validation("Invalid query parameters.")
            .with_validation(field, detail),
    )
}

pub(crate) fn not_found() -> ApiError {
    ApiError::from(libredev_common::Error::not_found())
}
