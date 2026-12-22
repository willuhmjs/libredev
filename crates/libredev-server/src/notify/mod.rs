//! R2 notification inbox (spec 14, inbox surface only; no email/webhook/
//! slack channels in this wave).
//!
//! Two halves:
//!
//! 1. **Generation.** Lifecycle events write `inbox_notifications` rows
//!    directly: [`service::record`] is called from the build projector
//!    ([`crate::builds::project`]) on terminal build outcomes and from the
//!    workspace create path. Each event is a [`service::NotifyEvent`] whose
//!    kind renders deterministically into a plain title/content pair in
//!    Rust, with the event params stored as the `payload` jsonb of a
//!    ledger `notification_messages` row (spec 14 "rendered-at-enqueue
//!    context (v1)"). No template rows and no dispatcher are involved:
//!    the ledger row is written `status='sent'` (`claim_due` never leases
//!    sent rows, so a future dispatcher lane cannot double-deliver), and
//!    its `dedupe_key` is the race-safe once-per-UTC-day dedupe via the
//!    unique index shipped in migration 0004.
//! 2. **Reads.** [`routes`] serves the two paths missing from the
//!    backfill inbox surface: `GET /notifications/unread` (the caller's
//!    unread count) and `PUT /notifications/read`, which reuses the
//!    backfill `POST /notifications/read` handler verbatim (spec-02 verb
//!    alias; one state-change implementation). `GET /notifications`,
//!    `GET /notifications/inbox`, and `POST /notifications/read` stay in
//!    [`crate::backfill`] and are not remounted here (axum merge panics on
//!    duplicate method+path).
//!
//! Kinds (spec 14 "Workspace Events"; the name is stored in
//! `inbox_notifications.template_name`, the spec 01 filter identifier):
//!
//! | kind                      | trigger                                   | params jsonb |
//! |---------------------------|-------------------------------------------|--------------|
//! | `workspace-created`       | `WorkspaceService::create` commit          | `workspace_name`, `template_name` |
//! | `workspace-build-failed`  | projector failure branch (`project_job`)   | `workspace_name`, `build_number`, transition, reason |
//! | `workspace-deleted`       | projector successful `delete` transition   | `workspace_name` |
//!
//! Kinds are plain and factual by design: no AI-flavored copy and no
//! orchestration references appear in any user-facing string.

pub mod handlers;
pub mod service;
pub mod store;

use axum::{
    Router,
    routing::{get, put},
};

use crate::AppState;

pub use service::{
    KIND_WORKSPACE_BUILD_FAILED, KIND_WORKSPACE_CREATED, KIND_WORKSPACE_DELETED, NotifyEvent,
    record,
};

/// The notify routes (paths relative to `/api/v1`), ready to merge into
/// the API router at the `api_router_with_auth` merge point. Owner-scoped
/// like every other inbox surface (spec 02: "Notification inbox - owner"):
/// both handlers act on `auth.user.id` only.
pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/notifications/unread", get(handlers::unread_count))
        .route(
            "/notifications/read",
            put(crate::backfill::notifications::mark_read),
        )
}
