//! Inbox notification endpoints: `GET /notifications`,
//! `GET /notifications/inbox`, `POST /notifications/read`,
//! `PUT /notifications/inbox/read-all`, and
//! `PUT /notifications/inbox/{id}/read`.
//!
//! Rows come from `inbox_notifications`, the table `libredev-notify`'s
//! `InboxChannel` delivers to (migration 0007 shape: `title`, `content`,
//! `template_name`, `read_at`, `archived_at`). Reads are scoped to the
//! authenticated user; archived rows are excluded from the inbox. Every
//! route enforces a credential-scope gate first: personal reads require
//! the narrow `read_personal` literal and personal read-state writes
//! require `update_personal`, so empty, generic-scope, and read-only
//! credentials fail closed on inbox mutations. These endpoints have no
//! foreign-target shape — every statement filters on the caller's own
//! `user_id`, which is the owner-scoping the engine's
//! [`crate::authorization::resolve::personal_self_service_floor`] provides
//! for the engine-checked personal surfaces.
//!
//! Both list paths serve the same handler: spec 02 freezes
//! `/notifications/inbox`, while the task brief names `/notifications`;
//! mounting both costs nothing and unblocks the bell
//! (`site/src/lib/api/queries/directories.ts` calls `inbox`). The frontend
//! `Notification` type has an optional `severity`; `inbox_notifications`
//! has no severity column, so the field is omitted rather than invented
//! (the frontend treats it as optional).

use axum::{
    Json, Router,
    extract::{Path, Query, State, rejection::JsonRejection},
    http::StatusCode,
    routing::put,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{PgPool, Row as _};
use uuid::Uuid;

use crate::{ApiError, ApiResult, AppState, authn::AuthContext};

use super::Page;

/// Largest accepted `limit`.
const MAX_PAGE_SIZE: i64 = 100;
/// Default inbox page size.
const DEFAULT_PAGE_SIZE: i64 = 20;
/// Upper bound on ids accepted by one `POST /notifications/read`.
const MAX_MARK_READ_IDS: usize = 500;

/// One inbox row; field names match the frontend `Notification` type
/// (plus `template_name`, the spec 01 filter identifier, which the UI
/// ignores).
#[derive(Debug, Clone, Serialize)]
pub struct InboxNotification {
    /// `inbox_notifications.id`.
    pub id: Uuid,
    /// Rendered title captured at enqueue time.
    pub title: String,
    /// Rendered content (spec 01 `content` column).
    pub content: String,
    /// `inbox_notifications.created_at`.
    pub created_at: DateTime<Utc>,
    /// `read_at IS NULL` inverted: `true` once the user has seen it.
    pub read: bool,
    /// Template public identifier (`inbox_notifications.template_name`).
    pub template_name: String,
}

/// Query parameters for the inbox list. Raw strings keep every rejection
/// inside the spec-17 validation envelope.
#[derive(Debug, Deserialize)]
pub struct InboxQuery {
    /// Page size, `1..=100`; default 20.
    pub limit: Option<String>,
    /// Opaque keyset cursor from a previous `next_cursor`.
    pub after: Option<String>,
    /// `true` returns only unread rows, `false` only read rows, absent
    /// returns both.
    pub unread: Option<String>,
}

/// `POST /notifications/read` body.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MarkReadRequest {
    /// Inbox ids to mark read. Ids the caller does not own are skipped.
    pub ids: Vec<Uuid>,
}

/// `POST /notifications/read` response.
#[derive(Debug, Serialize)]
pub struct MarkReadResponse {
    /// Rows whose `read_at` this call set.
    pub updated: u64,
}

/// Body of `PUT /notifications/inbox/{id}/read`: the caller's desired
/// per-row read state. `false` marks the row unread again.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SetRowReadRequest {
    /// Target read state for the row.
    pub read: bool,
}

/// `PUT /notifications/inbox/{id}/read` response.
#[derive(Debug, Serialize)]
pub struct SetRowReadResponse {
    /// `1` when the row transitioned, `0` when it already held `read`.
    pub updated: u64,
    /// The row's read state after this call (echoes the request; the row is
    /// known to exist because non-owned rows answer `404`).
    pub read: bool,
}

/// Owner-scoped inbox write surface, kept as a separate router so the route
/// inventory can record its intentional OpenAPI-snapshot exclusion (handoff:
/// the surface owner switches it to the API classification when
/// regenerating the snapshot) without hiding it from the mounted API.
pub fn inbox_write_routes() -> Router<AppState> {
    Router::new()
        .route("/notifications/inbox/read-all", put(mark_all_read))
        .route("/notifications/inbox/{id}/read", put(set_row_read))
}

/// `GET /notifications` and `GET /notifications/inbox`: the caller's
/// newest-first inbox, excluding archived rows.
///
/// # Errors
///
/// Returns `VALIDATION_FAILED` for bad filter values and `UNAVAILABLE`
/// without a database.
pub async fn list_inbox(
    State(state): State<AppState>,
    auth: AuthContext,
    Query(query): Query<InboxQuery>,
) -> ApiResult<Json<Page<InboxNotification>>> {
    // Personal inbox read: full sessions carry `libredev:all`, personal
    // read credentials carry `read_personal`, and empty-scope or
    // generic-scope credentials fail closed.
    auth.require_scope("read_personal")?;
    let pool = super::pool(&state)?;
    let limit = match query.limit.as_deref() {
        Some(raw) => {
            let parsed = raw
                .parse::<i64>()
                .map_err(|_| super::validation("limit", "expected an integer"))?;
            if !(1..=MAX_PAGE_SIZE).contains(&parsed) {
                return Err(super::validation(
                    "limit",
                    format!("must be between 1 and {MAX_PAGE_SIZE}"),
                ));
            }
            parsed
        }
        None => DEFAULT_PAGE_SIZE,
    };
    let after = query
        .after
        .as_deref()
        .filter(|raw| !raw.trim().is_empty())
        .map(|raw| {
            Uuid::parse_str(raw).map_err(|_| super::validation("after", "expected a cursor token"))
        })
        .transpose()?;
    let unread = match query.unread.as_deref() {
        None | Some("") => None,
        Some("true" | "1") => Some(true),
        Some("false" | "0") => Some(false),
        Some(_) => {
            return Err(super::validation("unread", "expected true or false"));
        }
    };

    // `inbox_notifications.id` is uuidv7, so id ordering is creation
    // ordering; newest first means id DESC.
    let mut sql = String::from(
        "SELECT id, title, content, created_at, read_at, template_name \
           FROM inbox_notifications \
          WHERE user_id = $1 AND deleted_at IS NULL AND archived_at IS NULL",
    );
    if unread == Some(true) {
        sql.push_str(" AND read_at IS NULL");
    } else if unread == Some(false) {
        sql.push_str(" AND read_at IS NOT NULL");
    }
    if after.is_some() {
        sql.push_str(" AND id < $2");
    }
    sql.push_str(if after.is_some() {
        " ORDER BY id DESC LIMIT $3"
    } else {
        " ORDER BY id DESC LIMIT $2"
    });

    let mut statement = sqlx::query(sqlx::AssertSqlSafe(sql)).bind(auth.user.id);
    if let Some(after) = after {
        statement = statement.bind(after);
    }
    statement = statement.bind(limit + 1);
    let rows = statement
        .fetch_all(pool)
        .await
        .map_err(|error| super::internal("list inbox", &error))?;

    // One extra row is the has-more probe; it never reaches the page.
    let has_more = i64::try_from(rows.len()).unwrap_or(i64::MAX) > limit;
    let take = usize::try_from(limit).unwrap_or(rows.len()).min(rows.len());
    let mut items = Vec::with_capacity(take);
    for row in rows.iter().take(take) {
        items.push(InboxNotification {
            id: row.try_get("id").map_err(row_failure)?,
            title: row.try_get("title").map_err(row_failure)?,
            content: row.try_get("content").map_err(row_failure)?,
            created_at: row.try_get("created_at").map_err(row_failure)?,
            read: row
                .try_get::<Option<DateTime<Utc>>, _>("read_at")
                .map_err(row_failure)?
                .is_some(),
            template_name: row.try_get("template_name").map_err(row_failure)?,
        });
    }
    let next_cursor = has_more
        .then(|| items.last())
        .flatten()
        .map(|item| item.id.simple().to_string());
    Ok(Json(Page { items, next_cursor }))
}

/// `POST /notifications/read`: set `read_at` on the caller's unread inbox
/// rows named by `ids`. Unknown, already-read, foreign, and archived ids
/// are skipped silently, so the call is idempotent.
///
/// # Errors
///
/// Returns `VALIDATION_FAILED` for a malformed body or an oversized id
/// list, and `UNAVAILABLE` without a database.
pub async fn mark_read(
    State(state): State<AppState>,
    auth: AuthContext,
    body: Result<Json<MarkReadRequest>, JsonRejection>,
) -> ApiResult<(StatusCode, Json<MarkReadResponse>)> {
    // Personal read-state write gate; empty, generic, and read-only
    // credentials fail closed.
    auth.require_scope("update_personal")?;
    let Json(request) = body.map_err(|_| {
        ApiError::from(
            libredev_common::Error::validation("Invalid mark-read payload.")
                .with_validation("body", "expected {\"ids\": [...]}"),
        )
    })?;
    if request.ids.len() > MAX_MARK_READ_IDS {
        return Err(super::validation(
            "ids",
            format!("at most {MAX_MARK_READ_IDS} ids per request"),
        ));
    }
    let pool = super::pool(&state)?;
    let updated = mark_rows_read(pool, auth.user.id, &request.ids).await?;
    Ok((StatusCode::OK, Json(MarkReadResponse { updated })))
}

/// `PUT /notifications/inbox/read-all`: set `read_at` on every unread,
/// non-archived row the caller owns — the whole inbox, not just a loaded
/// page. Idempotent: a second call updates zero rows.
///
/// # Errors
///
/// Returns `FORBIDDEN` for credentials without the personal-write scope and
/// `UNAVAILABLE` without a database.
pub async fn mark_all_read(
    State(state): State<AppState>,
    auth: AuthContext,
) -> ApiResult<(StatusCode, Json<MarkReadResponse>)> {
    // Personal read-state write gate; empty, generic, and read-only
    // credentials fail closed.
    auth.require_scope("update_personal")?;
    let pool = super::pool(&state)?;
    let updated = mark_inbox_read_all(pool, auth.user.id).await?;
    Ok((StatusCode::OK, Json(MarkReadResponse { updated })))
}

/// `PUT /notifications/inbox/{id}/read`: move one of the caller's inbox
/// rows to the requested read state (both read and unread transitions are
/// supported). Rows the caller does not own, archived rows, soft-deleted
/// rows, and unknown ids all answer `404`, so a foreign id is
/// indistinguishable from a missing one. Re-sending the row's current state
/// succeeds idempotently with `updated: 0`.
///
/// # Errors
///
/// Returns `VALIDATION_FAILED` for a malformed body, `NOT_FOUND` for a row
/// outside the caller's inbox, `FORBIDDEN` for credentials without the
/// personal-write scope, and `UNAVAILABLE` without a database.
pub async fn set_row_read(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(id): Path<Uuid>,
    body: Result<Json<SetRowReadRequest>, JsonRejection>,
) -> ApiResult<(StatusCode, Json<SetRowReadResponse>)> {
    // Personal read-state write gate; empty, generic, and read-only
    // credentials fail closed.
    auth.require_scope("update_personal")?;
    let Json(request) = body.map_err(|_| {
        ApiError::from(
            libredev_common::Error::validation("Invalid notification read-state payload.")
                .with_validation("body", "expected {\"read\": true|false}"),
        )
    })?;
    let pool = super::pool(&state)?;
    let target_read_at = request.read.then(Utc::now);
    // `IS DISTINCT FROM` keeps both transitions exact: only rows whose
    // `read_at` actually changes are written and counted.
    let updated = sqlx::query(
        "UPDATE inbox_notifications \
            SET read_at = $3, updated_at = now() \
          WHERE user_id = $1 AND id = $2 AND deleted_at IS NULL AND archived_at IS NULL \
            AND read_at IS DISTINCT FROM $3",
    )
    .bind(auth.user.id)
    .bind(id)
    .bind(target_read_at)
    .execute(pool)
    .await
    .map_err(|error| super::internal("set notification read state", &error))?
    .rows_affected();
    // The transition above skips rows already in the target state; confirm
    // the row exists in the caller's inbox so foreign/missing ids still 404.
    let present = sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS (SELECT 1 FROM inbox_notifications \
          WHERE user_id = $1 AND id = $2 AND deleted_at IS NULL AND archived_at IS NULL)",
    )
    .bind(auth.user.id)
    .bind(id)
    .fetch_one(pool)
    .await
    .map_err(|error| super::internal("check inbox row", &error))?;
    if !present {
        return Err(ApiError::from(libredev_common::Error::not_found()));
    }
    Ok((
        StatusCode::OK,
        Json(SetRowReadResponse {
            updated,
            read: request.read,
        }),
    ))
}

/// Mark every unread inbox row of `user_id` read; returns the number of
/// rows that transitioned. Exposed for dispatcher-facing lanes.
///
/// # Errors
///
/// Returns the [`crate::ApiError`] from the underlying statement.
pub async fn mark_inbox_read_all(pool: &PgPool, user_id: Uuid) -> Result<u64, ApiError> {
    let result = sqlx::query(
        "UPDATE inbox_notifications \
            SET read_at = now(), updated_at = now() \
          WHERE user_id = $1 AND read_at IS NULL AND deleted_at IS NULL AND archived_at IS NULL",
    )
    .bind(user_id)
    .execute(pool)
    .await
    .map_err(|error| super::internal("mark all notifications read", &error))?;
    Ok(result.rows_affected())
}

/// Mark the given rows of `user_id` read; returns the number of rows that
/// transitioned. Exposed for the dispatcher-facing lanes.
///
/// # Errors
///
/// Returns the [`crate::ApiError`] from the underlying statement.
pub async fn mark_rows_read(pool: &PgPool, user_id: Uuid, ids: &[Uuid]) -> Result<u64, ApiError> {
    if ids.is_empty() {
        return Ok(0);
    }
    let result = sqlx::query(
        "UPDATE inbox_notifications \
            SET read_at = now(), updated_at = now() \
          WHERE user_id = $1 AND id = ANY($2) AND read_at IS NULL AND deleted_at IS NULL",
    )
    .bind(user_id)
    .bind(ids)
    .execute(pool)
    .await
    .map_err(|error| super::internal("mark notifications read", &error))?;
    Ok(result.rows_affected())
}

fn row_failure(error: sqlx::Error) -> ApiError {
    super::internal("decode inbox row", &error)
}
