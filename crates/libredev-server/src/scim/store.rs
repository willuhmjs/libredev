//! SQL for the SCIM surface.
//!
//! The `scim_user_links` table (migration 0039) holds the `externalId`
//! anchor; everything identity-shaped still lives in `users` and
//! `organization_members`, mutated through the users lane's `pub(crate)`
//! store primitives from [`super::service`]. The list statement is the one
//! runtime-composed query here: its predicate fragments are lane-built (by
//! [`super::filter`]) and every user-supplied value is a bound parameter.

use sqlx::{PgConnection, PgPool, Row};
use uuid::Uuid;

use crate::ApiError;

use super::filter::Bind;
use super::internal;
use super::model::ScimUserRow;

/// The columns a SCIM resource is rendered from, joined against the
/// external-anchor table.
const SELECT_COLUMNS: &str = "u.id, u.username, u.email, u.name, u.status::text AS status, \
     u.login_type, u.created_at, u.updated_at, s.external_id";

/// The organization-scoped directory FROM clause: live users who are
/// members of `$1` (the directory organization), left-joined to their
/// external anchor. Membership here is the cross-organization isolation
/// boundary.
const DIRECTORY_FROM: &str = "FROM users u \
     JOIN organization_members om ON om.user_id = u.id AND om.organization_id = $1 \
     LEFT JOIN scim_user_links s ON s.user_id = u.id \
     WHERE u.deleted_at IS NULL AND ";

fn row_to_user(row: sqlx::postgres::PgRow) -> ScimUserRow {
    ScimUserRow {
        id: row.get("id"),
        username: row.get("username"),
        email: row.get("email"),
        name: row.get("name"),
        external_id: row.try_get("external_id").unwrap_or(None),
        status: row.get("status"),
        login_type: row.get("login_type"),
        created_at: row.get("created_at"),
        updated_at: row.get("updated_at"),
    }
}

/// The live member of `organization_id` whose id is `user_id`, with its
/// external anchor. `None` — unknown id, deleted row, or a user outside
/// the directory organization — answers SCIM 404 without disclosing which
/// of the three it was.
pub(crate) async fn user_in_directory(
    pool: &PgPool,
    organization_id: Uuid,
    user_id: Uuid,
) -> Result<Option<ScimUserRow>, ApiError> {
    let sql = format!(
        "SELECT {SELECT_COLUMNS} \
         FROM users u \
         JOIN organization_members om ON om.user_id = u.id AND om.organization_id = $1 \
         LEFT JOIN scim_user_links s ON s.user_id = u.id \
         WHERE u.id = $2 AND u.deleted_at IS NULL"
    );
    let row = sqlx::query(sqlx::AssertSqlSafe(sql))
        .bind(organization_id)
        .bind(user_id)
        .fetch_optional(pool)
        .await
        .map_err(|error| internal("scim fetch user", &error))?;
    Ok(row.map(row_to_user))
}

/// Resolve a resource id the SCIM layer accepts: a UUID only (the SCIM id
/// is `users.id` verbatim, so a non-UUID id cannot name a resource).
pub(crate) fn parse_resource_id(raw: &str) -> Option<Uuid> {
    raw.parse::<Uuid>().ok()
}

/// The live user (any organization) that owns `external_id`, if any.
pub(crate) async fn user_by_external_id(
    pool: &PgPool,
    external_id: &str,
) -> Result<Option<ScimUserRow>, ApiError> {
    let sql = format!(
        "SELECT {SELECT_COLUMNS} \
         FROM scim_user_links s \
         JOIN users u ON u.id = s.user_id AND u.deleted_at IS NULL \
         WHERE s.external_id = $1"
    );
    let row = sqlx::query(sqlx::AssertSqlSafe(sql))
        .bind(external_id)
        .fetch_optional(pool)
        .await
        .map_err(|error| internal("scim fetch by external id", &error))?;
    Ok(row.map(row_to_user))
}

/// Live users (any organization) claiming `username` or `email`, used by
/// the create path's idempotency and uniqueness checks. Two rows suffice:
/// one username match plus one email match. A second distinct live claimant
/// must not hide behind `LIMIT 1` (it would let a create adopt a suspended
/// username match while the email still belongs to a live account). The
/// directory anchor rides along.
pub(crate) async fn users_matching_username_or_email(
    pool: &PgPool,
    username: &str,
    email: &str,
) -> Result<Vec<ScimUserRow>, ApiError> {
    let sql = format!(
        "SELECT {SELECT_COLUMNS} \
         FROM users u \
         LEFT JOIN scim_user_links s ON s.user_id = u.id \
         WHERE u.deleted_at IS NULL \
           AND (lower(u.username) = lower($1) OR lower(u.email) = lower($2)) \
         ORDER BY u.created_at, u.id \
         LIMIT 2"
    );
    let rows = sqlx::query(sqlx::AssertSqlSafe(sql))
        .bind(username)
        .bind(email)
        .fetch_all(pool)
        .await
        .map_err(|error| internal("scim fetch by username or email", &error))?;
    Ok(rows.into_iter().map(row_to_user).collect())
}

/// Attach or move the external anchor inside the caller's transaction.
/// The unique index on `external_id` remains the race guard: a violation
/// surfaces as SQLSTATE 23505 for the service to map to SCIM `uniqueness`.
pub(crate) async fn put_external_id_tx(
    conn: &mut PgConnection,
    user_id: Uuid,
    external_id: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO scim_user_links (user_id, external_id) VALUES ($1, $2) \
         ON CONFLICT (user_id) DO UPDATE SET external_id = EXCLUDED.external_id, updated_at = now()",
    )
    .bind(user_id)
    .bind(external_id)
    .execute(&mut *conn)
    .await
    .map(|_| ())
}

/// Whether `external_id` has an anchor row at all (live user or not).
/// Distinguishes "anchor is free" from "anchor is orphaned on a deleted
/// identity" in the create ladder.
pub(crate) async fn external_id_taken(pool: &PgPool, external_id: &str) -> Result<bool, ApiError> {
    let row = sqlx::query(
        "SELECT EXISTS (SELECT 1 FROM scim_user_links WHERE external_id = $1) AS taken",
    )
    .bind(external_id)
    .fetch_one(pool)
    .await
    .map_err(|error| internal("scim anchor probe", &error))?;
    Ok(row.get("taken"))
}

/// One directory page plus the total count for the same predicate.
///
/// Placeholder order is fixed: organization is `$1`, filter binds follow
/// as `$2..$n`, then LIMIT/OFFSET close the page statement. The predicate
/// string comes from the compiled filter (or `"true"`), never from raw
/// user text.
pub(crate) async fn list_directory_users(
    pool: &PgPool,
    organization_id: Uuid,
    predicate: Option<&str>,
    binds: &[Bind],
    limit: i64,
    offset: i64,
) -> Result<(Vec<ScimUserRow>, i64), ApiError> {
    let predicate = predicate.unwrap_or("true");

    let mut count_query = sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT count(*) AS total {DIRECTORY_FROM}{predicate}"
    )))
    .bind(organization_id);
    count_query = bind_filter_params(count_query, binds);
    let total: i64 = count_query
        .fetch_one(pool)
        .await
        .map_err(|error| internal("scim count users", &error))?
        .get("total");

    let last = i64::try_from(binds.len()).unwrap_or(i64::MAX);
    let page_sql = format!(
        "SELECT {SELECT_COLUMNS} {DIRECTORY_FROM}{predicate} \
         ORDER BY u.created_at, u.id LIMIT ${} OFFSET ${}",
        last + 2,
        last + 3
    );
    let mut page_query = sqlx::query(sqlx::AssertSqlSafe(page_sql)).bind(organization_id);
    page_query = bind_filter_params(page_query, binds);
    page_query = page_query.bind(limit).bind(offset);
    let rows = page_query
        .fetch_all(pool)
        .await
        .map_err(|error| internal("scim list users", &error))?;
    Ok((rows.into_iter().map(row_to_user).collect(), total))
}

fn bind_filter_params<'q>(
    mut query: sqlx::query::Query<'q, sqlx::Postgres, sqlx::postgres::PgArguments>,
    binds: &'q [Bind],
) -> sqlx::query::Query<'q, sqlx::Postgres, sqlx::postgres::PgArguments> {
    for bind in binds {
        query = match bind {
            Bind::Text(text) => query.bind(text.clone()),
            Bind::Uuid(id) => query.bind(*id),
            Bind::Bool(value) => query.bind(*value),
        };
    }
    query
}
