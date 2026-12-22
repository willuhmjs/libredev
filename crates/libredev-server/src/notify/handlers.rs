//! Inbox read handlers for the notify routes (spec 14 inbox surface).

use axum::{Json, extract::State};
use serde::Serialize;

use crate::{ApiResult, AppState, authn::AuthContext, backfill};

/// `GET /notifications/unread` response: the caller's unread inbox count,
/// mirroring the list semantics (archived and soft-deleted rows excluded).
/// The frontend bell can cheaply badge this instead of paging the list.
#[derive(Debug, Serialize)]
pub struct UnreadCount {
    /// Unread `inbox_notifications` rows owned by the caller.
    pub count: i64,
}

/// `GET /notifications/unread`: unread count for the authenticated user.
/// Owner-scoped like the inbox list (spec 02): the query filters on
/// `auth.user.id`, so cross-organization reads are impossible.
pub async fn unread_count(
    State(state): State<AppState>,
    auth: AuthContext,
) -> ApiResult<Json<UnreadCount>> {
    let pool = backfill::pool(&state)?;
    let count = super::store::count_unread(pool, auth.user.id).await?;
    Ok(Json(UnreadCount { count }))
}
