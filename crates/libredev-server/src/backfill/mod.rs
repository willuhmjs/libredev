//! Backfilled frontend read APIs: full user profiles, the notification
//! inbox, and usage insights.
// Transitional boot-wave surface: helpers here are wired as their parity
// lanes land (quota/insights/app parity own the rest); track deletions there.
#![allow(
    dead_code,
    reason = "boot-wave transitional surface consumed by \
                              follow-on parity lanes"
)]
//!
//! These are the endpoints the frontend lane's missing-endpoint register
//! (`libredev-specs/STATUS.md`) blocks on: the app guard
//! (`site/src/routes/+layout.ts`) stays logged-out without `GET /users/me`,
//! and the bell, users page, and monitoring page need the inbox, user list,
//! and insights reads. Everything lives in one module so a single router
//! mount wires the whole surface:
//!
//! ```text
//! // in `router::api_router_with_auth`, alongside the other domain merges:
//! .merge(crate::backfill::backfill_router())
//! ```
//!
//! and the matching `pub mod backfill;` in `lib.rs` (see the lane's
//! HANDOFFS).
//!
//! Storage is the canonical baseline schema, read through [`AppState::db`]
//! directly: `users`, `organization_members`, `roles`, `role_assignments`,
//! `user_identities`, `inbox_notifications`, `workspaces`,
//! `workspace_builds`, `workspace_agents`, and `connection_logs`. Inbox
//! rows are exactly the rows `libredev-notify`'s `InboxChannel` writes
//! (migration 0007 shape), so no tables or migrations are added here.

pub mod insights;
pub mod notifications;
pub mod users;

use axum::{
    Router,
    routing::{get, post},
};
use serde::Serialize;
use sqlx::PgPool;

use crate::{ApiError, AppState};

/// Cursor pagination envelope: `{ "items": [...], "next_cursor": ... }`,
/// the `Page<T>` shape `site/src/lib/api/types.gen.ts` parses.
/// `next_cursor` is `null` on the last page.
#[derive(Debug, Clone, Serialize)]
pub struct Page<T> {
    /// Page contents in stable order.
    pub items: Vec<T>,
    /// Opaque keyset cursor for the next page; `None` serializes to `null`.
    pub next_cursor: Option<String>,
}

/// All backfilled routes, relative to `/api/v1`.
pub fn backfill_router() -> Router<AppState> {
    Router::new()
        .route("/users/me", get(users::me).patch(users::update_me))
        .route("/users", get(users::list))
        .route("/users/{user}", get(users::get))
        .route("/notifications", get(notifications::list_inbox))
        .route("/notifications/inbox", get(notifications::list_inbox))
        .route("/notifications/read", post(notifications::mark_read))
        .merge(notifications::inbox_write_routes())
        .route("/insights/usage", get(insights::usage))
        .route("/insights/daus", get(insights::daus))
        .route("/insights/user-activity", get(insights::user_activity))
        .route("/insights/user-latency", get(insights::user_latency))
        .route("/insights/templates", get(insights::templates))
        .route(
            "/insights/user-status-counts",
            get(insights::user_status_counts),
        )
}

/// Resolve the deployment database, or answer the spec-17 `UNAVAILABLE`
/// envelope when the pool is not connected.
///
/// # Errors
///
/// Returns [`crate::ApiError`] with code `UNAVAILABLE` (HTTP 503) when
/// [`AppState::db`] is `None`.
pub(crate) fn pool(state: &AppState) -> Result<&PgPool, ApiError> {
    state.db.as_ref().ok_or_else(|| {
        ApiError::from(libredev_common::Error::unavailable(
            "The database is not connected.",
        ))
    })
}

/// Validation failure naming the offending field (spec 17 section 2.1).
pub(crate) fn validation(field: &str, detail: impl Into<String>) -> ApiError {
    ApiError::from(
        libredev_common::Error::validation("Invalid query parameters.")
            .with_validation(field, detail),
    )
}

/// Database failure envelope; the detail carries the driver message for
/// operators, never for end users.
pub(crate) fn internal(context: &str, error: &sqlx::Error) -> ApiError {
    tracing::warn!(%error, context, "backfill query failed");
    ApiError::from(
        libredev_common::Error::internal("The request could not be completed.")
            .with_detail(error.to_string()),
    )
}
