//! User read/write endpoints: `GET /users/me`, `PATCH /users/me`,
//! `GET /users`, and `GET /users/{username-or-id}`.
//!
//! The `User` response is the field-for-field shape
//! `site/src/lib/api/types.gen.ts` declares; the app guard
//! (`site/src/routes/+layout.ts`) refuses to render while it is missing.
//! Appearance/theme preferences and `hide_active_suggestion`-style booleans
//! are intentionally absent: the baseline `users` table (migration 0001)
//! has no column for them, and inventing one requires a migration that is
//! out of this lane's scope. `PATCH /users/me` therefore rejects unknown
//! fields with `VALIDATION_FAILED` instead of silently dropping them.
//!
//! The module also owns the restricted principal-projection reads consumed
//! by the template-ACL picker (`templates/sharing.rs`,
//! `reports/template-acl-principal-discovery.md`): [`search_active_members`]
//! and [`search_org_groups`] answer "who could this grant target" with an
//! id/handle/display-name projection only — no email, activity, role,
//! membership, or quota fields — and are gated by the caller's template
//! update authority, not by the general user-directory read policy above.

use axum::{
    Json,
    extract::{Path, Query, State, rejection::JsonRejection},
};
use chrono::{DateTime, Utc};
use libredev_types::template_principals::{EligiblePrincipal, TemplatePrincipalKind};
use serde::{Deserialize, Serialize};
use sqlx::{PgPool, Row as _};
use uuid::Uuid;

use crate::{ApiError, ApiResult, AppState, authn::AuthContext};

use super::Page;

/// Largest accepted `limit`; matches the audit search cap's order of
/// magnitude while staying below the frontend's page sizes' needs.
const MAX_PAGE_SIZE: i64 = 100;
/// Default page size for `GET /users` (the users page requests 50).
const DEFAULT_PAGE_SIZE: i64 = 50;
/// Upper bound on `PATCH /users/me` free-text fields.
const MAX_FULL_NAME_LEN: usize = 64;
/// Upper bound on `PATCH /users/me` `avatar_url`.
const MAX_AVATAR_URL_LEN: usize = 2048;

/// Account state; the wire values are the `user_status` enum spellings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum UserStatus {
    /// Signed up but not activated.
    Dormant,
    /// Normal account.
    Active,
    /// Administratively disabled; sessions are refused.
    Suspended,
}

impl UserStatus {
    fn parse(value: &str) -> Option<Self> {
        match value {
            "dormant" => Some(Self::Dormant),
            "active" => Some(Self::Active),
            "suspended" => Some(Self::Suspended),
            _ => None,
        }
    }
}

/// How the account authenticates. The closed wire vocabulary is the
/// frontend `LoginType` union; `unknown` covers methods the UI does not
/// model yet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LoginType {
    /// Password credential.
    Password,
    /// Linked OIDC identity.
    Oidc,
    /// Machine token login.
    Token,
    /// `OAuth2` application grant.
    Oauth2App,
    /// No interactive login; the principal uses scoped API tokens only.
    None,
    /// A linked identity method the wire vocabulary has no name for.
    Unknown,
}

/// Role summary attached to each user; matches the frontend `SlimRole`.
#[derive(Debug, Clone, Serialize)]
pub struct SlimRole {
    /// Stable role identifier.
    pub name: String,
    /// Display label; falls back to `name` in the UI when empty.
    pub display_name: String,
    /// Owning organization; `null` for site-scope roles.
    pub organization_id: Option<Uuid>,
}

/// Full user profile; field names and nullability match the frontend
/// `User` type exactly (spec 16 vocabulary).
#[derive(Debug, Clone, Serialize)]
pub struct User {
    /// `users.id`.
    pub id: Uuid,
    /// `users.username`.
    pub username: String,
    /// `users.name` (display/full name).
    pub name: String,
    /// `users.avatar_url`.
    pub avatar_url: String,
    /// `users.email`.
    pub email: String,
    /// `users.created_at`.
    pub created_at: DateTime<Utc>,
    /// `users.updated_at`.
    pub updated_at: DateTime<Utc>,
    /// `users.last_seen_at`; `null` when never observed.
    pub last_seen_at: Option<DateTime<Utc>>,
    /// `users.status`.
    pub status: UserStatus,
    /// Durable `users.login_type`, with linked identities retained as a
    /// compatibility fallback for rows written by older provisioners.
    pub login_type: LoginType,
    /// `users.is_service_account`; true only for machine principals.
    pub is_service_account: bool,
    /// Organizations the user belongs to (`organization_members`).
    pub organization_ids: Vec<Uuid>,
    /// Roles from `role_assignments` joined with live `roles` rows.
    pub roles: Vec<SlimRole>,
}

/// `PATCH /users/me` body. Unknown fields (for example `theme_option`)
/// are rejected: nothing in the baseline schema stores them yet.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateUserRequest {
    /// Replace the full/display name.
    pub name: Option<String>,
    /// Replace the username.
    pub username: Option<String>,
    /// Legacy wire field. Present values, including JSON null, are rejected;
    /// email changes use the verified workflow rather than ordinary mutation.
    #[serde(default, deserialize_with = "deserialize_present_email")]
    pub email: Option<Option<String>>,
    /// Replace the avatar URL; empty string clears it.
    pub avatar_url: Option<String>,
}

fn deserialize_present_email<'de, D>(
    deserializer: D,
) -> Result<Option<Option<String>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Ok(Some(Option::<String>::deserialize(deserializer)?))
}

/// Query parameters for `GET /users`. Kept as raw strings so every
/// rejection is a spec-17 validation envelope naming the field (the audit
/// search surface uses the same idiom).
#[derive(Debug, Deserialize)]
pub struct ListUsersQuery {
    /// Substring matched case-insensitively against username, email, and
    /// full name.
    pub q: Option<String>,
    /// Exact status filter: `active`, `dormant`, or `suspended`.
    pub status: Option<String>,
    /// Page size, `1..=100`; default 50.
    pub limit: Option<String>,
    /// Opaque keyset cursor from a previous `next_cursor`.
    pub after: Option<String>,
    /// Restrict to members of this organization.
    pub organization_id: Option<String>,
    /// Restrict to machine principals (`true`) or human users (`false`).
    pub service_account: Option<String>,
}

/// `GET /users/me`: the authenticated user's full profile.
///
/// # Errors
///
/// Returns `UNAVAILABLE` without a database, and `NOT_FOUND` when the
/// authenticated principal has no live `users` row.
pub async fn me(State(state): State<AppState>, auth: AuthContext) -> ApiResult<Json<User>> {
    let pool = super::pool(&state)?;
    let mut users = load(pool, std::slice::from_ref(&auth.user.id)).await?;
    users
        .pop()
        .map(Json)
        .ok_or_else(|| ApiError::from(libredev_common::Error::not_found()))
}

/// `PATCH /users/me`: update the self-service profile fields the baseline
/// schema backs (`name`, `username`, `avatar_url`). The legacy `email` wire
/// field is still decoded for compatibility, but any attempted email change
/// is refused here and must use the verified email-change workflow instead.
///
/// # Errors
///
/// Returns `VALIDATION_FAILED` for malformed, empty, or email-bearing bodies,
/// `CONFLICT` when the new username is taken, and `NOT_FOUND` when the
/// principal's row is gone.
pub async fn update_me(
    State(state): State<AppState>,
    auth: AuthContext,
    body: Result<Json<UpdateUserRequest>, JsonRejection>,
) -> ApiResult<Json<User>> {
    let Json(request) = body.map_err(|_| {
        ApiError::from(
            libredev_common::Error::validation("Invalid profile update payload.")
                .with_validation("body", "expected a JSON object of profile fields"),
        )
    })?;
    if request.email.is_some() {
        return Err(super::validation(
            "email",
            "email changes require recent reauthentication and verification of the new address",
        ));
    }
    let pool = super::pool(&state)?;
    let mut sets: Vec<String> = Vec::new();
    let mut index = 2usize; // $1 is the user id
    if let Some(name) = &request.name {
        if name.len() > MAX_FULL_NAME_LEN {
            return Err(super::validation(
                "name",
                format!("must be at most {MAX_FULL_NAME_LEN} bytes"),
            ));
        }
        sets.push(format!("name = ${index}"));
        index += 1;
    }
    if let Some(username) = &request.username {
        if let Some(detail) = username_error(username) {
            return Err(super::validation("username", detail));
        }
        sets.push(format!("username = ${index}"));
        index += 1;
    }
    if let Some(avatar_url) = &request.avatar_url {
        if avatar_url.len() > MAX_AVATAR_URL_LEN {
            return Err(super::validation(
                "avatar_url",
                format!("must be at most {MAX_AVATAR_URL_LEN} bytes"),
            ));
        }
        sets.push(format!("avatar_url = ${index}"));
    }
    if sets.is_empty() {
        return Err(ApiError::from(
            libredev_common::Error::validation("Nothing to update.").with_validation(
                "body",
                "provide at least one of name, username, avatar_url",
            ),
        ));
    }
    let sql = format!(
        "UPDATE users SET {}, updated_at = now() \
         WHERE id = $1 AND deleted_at IS NULL",
        sets.join(", ")
    );
    let mut query = sqlx::query(sqlx::AssertSqlSafe(sql)).bind(auth.user.id);
    if let Some(name) = &request.name {
        query = query.bind(name);
    }
    if let Some(username) = &request.username {
        query = query.bind(username);
    }
    if let Some(avatar_url) = &request.avatar_url {
        query = query.bind(avatar_url);
    }
    let result = query.execute(pool).await.map_err(|error| {
        if is_unique_violation(&error) {
            ApiError::from(libredev_common::Error::conflict(
                "That username is already taken.",
            ))
        } else {
            super::internal("update profile", &error)
        }
    })?;
    if result.rows_affected() == 0 {
        return Err(ApiError::from(libredev_common::Error::not_found()));
    }
    let mut users = load(pool, std::slice::from_ref(&auth.user.id)).await?;
    users
        .pop()
        .map(Json)
        .ok_or_else(|| ApiError::from(libredev_common::Error::not_found()))
}

/// `GET /users`: cursor-paginated user list ordered by creation order
/// (`users.id`, which is uuidv7), with `q`, `status`, and
/// `organization_id` filters.
///
/// # Errors
///
/// Returns `VALIDATION_FAILED` for bad filter values, `FORBIDDEN` for a
/// token without the `read` scope, and `UNAVAILABLE` without a database.
pub async fn list(
    State(state): State<AppState>,
    auth: AuthContext,
    authz: crate::authorization::Authorizer,
    Query(query): Query<ListUsersQuery>,
) -> ApiResult<Json<Page<User>>> {
    use std::fmt::Write as _;

    auth.require_scope("read")?;
    authz.require(
        crate::authorization::Action::Read,
        &crate::authorization::Resource::new(crate::authorization::resources::USER).in_any_org(),
    )?;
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
    let status = match query.status.as_deref() {
        Some(raw) => Some(UserStatus::parse(raw).map_or_else(
            || Err(super::validation("status", "active, dormant, or suspended")),
            |status| Ok::<_, ApiError>(status.to_wire_str().to_owned()),
        )?),
        None => None,
    };
    let pattern = query
        .q
        .as_deref()
        .filter(|raw| !raw.trim().is_empty())
        .map(|raw| format!("%{}%", escape_like(raw.trim())));
    let organization_id = query
        .organization_id
        .as_deref()
        .filter(|raw| !raw.trim().is_empty())
        .map(|raw| {
            Uuid::parse_str(raw)
                .map_err(|_| super::validation("organization_id", "expected a UUID"))
        })
        .transpose()?;
    let service_account = query
        .service_account
        .as_deref()
        .map(|raw| match raw.trim().to_ascii_lowercase().as_str() {
            "true" | "1" => Ok(true),
            "false" | "0" => Ok(false),
            _ => Err(super::validation(
                "service_account",
                "expected true or false",
            )),
        })
        .transpose()?;
    let after = query
        .after
        .as_deref()
        .filter(|raw| !raw.trim().is_empty())
        .map(|raw| {
            Uuid::parse_str(raw).map_err(|_| super::validation("after", "expected a cursor token"))
        })
        .transpose()?;

    if let Some(organization_id) = organization_id {
        authz.require(
            crate::authorization::Action::Read,
            &crate::authorization::Resource::new(crate::authorization::resources::USER)
                .in_org(organization_id),
        )?;
    }

    let mut conditions: Vec<String> = Vec::new();
    let mut index = 1usize;
    if status.is_some() {
        conditions.push(format!("status = ${index}::user_status"));
        index += 1;
    }
    if pattern.is_some() {
        // One placeholder is reused across the three columns; it binds once.
        conditions.push(format!(
            "(username ILIKE ${index} OR email ILIKE ${index} OR name ILIKE ${index})"
        ));
        index += 1;
    }
    if organization_id.is_some() {
        conditions.push(format!(
            "EXISTS (SELECT 1 FROM organization_members om \
             WHERE om.user_id = users.id AND om.organization_id = ${index})"
        ));
        index += 1;
    }
    if service_account.is_some() {
        conditions.push(format!("is_service_account = ${index}::boolean"));
        index += 1;
    }
    if after.is_some() {
        conditions.push(format!("id > ${index}"));
        index += 1;
    }
    // An unfiltered directory is site-wide only for a site-level reader.
    // Organization readers see just their own memberships; this prevents an
    // org admin from enumerating machine principals in another tenant.
    let visibility_memberships = if organization_id.is_none()
        && !authz
            .decision(
                crate::authorization::Action::Read,
                &crate::authorization::Resource::new(crate::authorization::resources::USER),
            )
            .is_allow()
    {
        let memberships = authz.actor().memberships.clone();
        conditions.push(format!(
            "EXISTS (SELECT 1 FROM organization_members om \
             WHERE om.user_id = users.id AND om.organization_id = ANY(${index}::uuid[]))"
        ));
        index += 1;
        Some(memberships)
    } else {
        None
    };
    let mut sql = String::from("SELECT id FROM users WHERE deleted_at IS NULL AND NOT is_system");
    for condition in &conditions {
        sql.push_str(" AND ");
        sql.push_str(condition);
    }
    let _ = write!(sql, " ORDER BY id LIMIT ${index}");

    let mut statement = sqlx::query(sqlx::AssertSqlSafe(sql));
    if let Some(status) = &status {
        statement = statement.bind(status.clone());
    }
    if let Some(pattern) = &pattern {
        statement = statement.bind(pattern.clone());
    }
    if let Some(organization_id) = organization_id {
        statement = statement.bind(organization_id);
    }
    if let Some(service_account) = service_account {
        statement = statement.bind(service_account);
    }
    if let Some(after) = after {
        statement = statement.bind(after);
    }
    if let Some(memberships) = visibility_memberships {
        statement = statement.bind(memberships);
    }
    statement = statement.bind(limit + 1);
    let rows = statement
        .fetch_all(pool)
        .await
        .map_err(|error| super::internal("list users", &error))?;

    // Fetching one extra row is the has-more probe; it never leaks into the
    // page, and the cursor is the last returned id.
    let has_more = i64::try_from(rows.len()).unwrap_or(i64::MAX) > limit;
    let ids: Vec<Uuid> = rows
        .iter()
        .take(usize::try_from(limit).unwrap_or(rows.len()))
        .map(|row| row.get::<Uuid, _>("id"))
        .collect();
    let next_cursor = has_more
        .then(|| ids.last())
        .flatten()
        .map(|id| id.simple().to_string());
    let items = load(pool, &ids).await?;
    Ok(Json(Page { items, next_cursor }))
}

/// `GET /users/{user}`: fetch one user by UUID or username (case
/// insensitive, matching the `users_username_active` partial index).
///
/// # Errors
///
/// Returns `FORBIDDEN` without the `read` scope, `NOT_FOUND` for a missing
/// or deleted user, and `UNAVAILABLE` without a database.
pub async fn get(
    State(state): State<AppState>,
    auth: AuthContext,
    authz: crate::authorization::Authorizer,
    Path(identifier): Path<String>,
) -> ApiResult<Json<User>> {
    auth.require_scope("read")?;
    let pool = super::pool(&state)?;
    let row = if let Ok(id) = Uuid::parse_str(&identifier) {
        sqlx::query("SELECT id FROM users WHERE id = $1 AND deleted_at IS NULL")
            .bind(id)
            .fetch_optional(pool)
            .await
    } else {
        sqlx::query("SELECT id FROM users WHERE lower(username) = lower($1) AND deleted_at IS NULL")
            .bind(identifier.trim())
            .fetch_optional(pool)
            .await
    }
    .map_err(|error| super::internal("get user", &error))?;
    let id = row.map(|row| row.get::<Uuid, _>("id"));
    let Some(id) = id else {
        return Err(ApiError::from(libredev_common::Error::not_found()));
    };
    if id != auth.user.id {
        require_principal_action(
            &state,
            &authz,
            id,
            crate::authorization::resources::USER,
            crate::authorization::Action::Read,
        )
        .await?;
    }
    let mut users = load(pool, &[id]).await?;
    users
        .pop()
        .map(Json)
        .ok_or_else(|| ApiError::from(libredev_common::Error::not_found()))
}

impl UserStatus {
    /// The `user_status` enum spelling used in SQL binds.
    const fn to_wire_str(self) -> &'static str {
        match self {
            Self::Dormant => "dormant",
            Self::Active => "active",
            Self::Suspended => "suspended",
        }
    }
}

/// Load full profiles for `ids`, preserving the requested order. Users
/// without a live `users` row are omitted.
pub async fn load(pool: &PgPool, ids: &[Uuid]) -> Result<Vec<User>, ApiError> {
    if ids.is_empty() {
        return Ok(Vec::new());
    }
    let rows = sqlx::query(
        "SELECT id, username, name, avatar_url, email, status::text AS status, \
                login_type, is_service_account, created_at, updated_at, last_seen_at \
           FROM users WHERE deleted_at IS NULL AND id = ANY($1)",
    )
    .bind(ids)
    .fetch_all(pool)
    .await
    .map_err(|error| super::internal("load users", &error))?;

    let memberships = sqlx::query(
        "SELECT user_id, array_agg(organization_id) AS organization_ids \
           FROM organization_members WHERE user_id = ANY($1) GROUP BY user_id",
    )
    .bind(ids)
    .fetch_all(pool)
    .await
    .map_err(|error| super::internal("load memberships", &error))?;

    let role_rows = sqlx::query(
        "SELECT ra.user_id, r.name, r.display_name, r.organization_id \
           FROM role_assignments ra \
           JOIN roles r ON r.id = ra.role_id AND r.deleted_at IS NULL \
          WHERE ra.user_id = ANY($1) \
          GROUP BY ra.user_id, r.name, r.display_name, r.organization_id \
          ORDER BY r.name",
    )
    .bind(ids)
    .fetch_all(pool)
    .await
    .map_err(|error| super::internal("load roles", &error))?;

    let identity_rows = sqlx::query(
        "SELECT user_id, array_agg(DISTINCT method) AS methods \
           FROM user_identities WHERE user_id = ANY($1) GROUP BY user_id",
    )
    .bind(ids)
    .fetch_all(pool)
    .await
    .map_err(|error| super::internal("load identities", &error))?;

    let mut users = Vec::with_capacity(rows.len());
    for row in rows {
        let id: Uuid = row.try_get("id").map_err(|error| row_error(&error))?;
        let status = UserStatus::parse(&row.try_get::<String, _>("status").unwrap_or_default())
            .ok_or_else(|| {
                ApiError::from(libredev_common::Error::internal(
                    "The user record carries an unknown status.",
                ))
            })?;
        let mut organization_ids = Vec::new();
        for membership in &memberships {
            if membership.try_get::<Uuid, _>("user_id").ok() == Some(id) {
                organization_ids = membership
                    .try_get("organization_ids")
                    .map_err(|error| row_error(&error))?;
                break;
            }
        }
        let roles = role_rows
            .iter()
            .filter(|role| role.try_get::<Uuid, _>("user_id").ok() == Some(id))
            .map(|role| {
                Ok(SlimRole {
                    name: role.try_get("name").map_err(|error| row_error(&error))?,
                    display_name: role
                        .try_get("display_name")
                        .map_err(|error| row_error(&error))?,
                    organization_id: role
                        .try_get("organization_id")
                        .map_err(|error| row_error(&error))?,
                })
            })
            .collect::<Result<Vec<_>, ApiError>>()?;
        let mut login_methods: Option<Vec<String>> = None;
        for identity in &identity_rows {
            if identity.try_get::<Uuid, _>("user_id").ok() == Some(id) {
                login_methods = identity
                    .try_get("methods")
                    .map_err(|error| row_error(&error))?;
                break;
            }
        }
        let stored_login_type: String = row
            .try_get("login_type")
            .map_err(|error| row_error(&error))?;
        let is_service_account: bool = row
            .try_get("is_service_account")
            .map_err(|error| row_error(&error))?;
        let login_type = if is_service_account {
            LoginType::None
        } else {
            login_type_from_storage(&stored_login_type, login_methods.as_deref())
        };
        users.push(User {
            id,
            username: row.try_get("username").map_err(|error| row_error(&error))?,
            name: row.try_get("name").map_err(|error| row_error(&error))?,
            avatar_url: row
                .try_get("avatar_url")
                .map_err(|error| row_error(&error))?,
            email: row.try_get("email").map_err(|error| row_error(&error))?,
            created_at: row
                .try_get("created_at")
                .map_err(|error| row_error(&error))?,
            updated_at: row
                .try_get("updated_at")
                .map_err(|error| row_error(&error))?,
            last_seen_at: row
                .try_get("last_seen_at")
                .map_err(|error| row_error(&error))?,
            status,
            login_type,
            is_service_account,
            organization_ids,
            roles,
        });
    }
    // `load` is order preserving: callers pass ids in page order.
    let mut by_id: std::collections::HashMap<Uuid, User> =
        users.drain(..).map(|user| (user.id, user)).collect();
    Ok(ids.iter().filter_map(|id| by_id.remove(id)).collect())
}

/// Prefer the durable login column, while retaining the identity-derived
/// fallback for rows written before migration 0042. A service account always
/// projects `none`, never an identity method left behind by an old link.
fn login_type_from_storage(stored: &str, methods: Option<&[String]>) -> LoginType {
    match stored {
        "none" => LoginType::None,
        "oidc" => LoginType::Oidc,
        "token" => LoginType::Token,
        "oauth2_app" => LoginType::Oauth2App,
        "unknown" => LoginType::Unknown,
        _ => login_type_from_methods(methods),
    }
}

/// Derive the wire login type from the linked identity methods. The
/// baseline schema stores login routing in `user_identities`, not on
/// `users`, so the most specific known method wins.
fn login_type_from_methods(methods: Option<&[String]>) -> LoginType {
    let Some(methods) = methods else {
        return LoginType::Password;
    };
    if methods.iter().any(|method| method == "oidc") {
        LoginType::Oidc
    } else if methods.iter().any(|method| method == "token") {
        LoginType::Token
    } else if methods.iter().any(|method| method == "oauth2_app") {
        LoginType::Oauth2App
    } else if methods.is_empty() {
        LoginType::Password
    } else {
        LoginType::Unknown
    }
}

/// Backfill's local principal-read guard. This intentionally mirrors the
/// users/PAT lane's `require_principal_action`: path-included backfill test
/// harnesses do not define a `crate::users` module, so a cross-module call
/// would make those harnesses fail before they can run. Keep the tenant rule
/// here in sync; the shared-helper consolidation is tracked in
/// `reports/service-accounts-lane.md`.
async fn require_principal_action(
    state: &AppState,
    authz: &crate::authorization::Authorizer,
    target: Uuid,
    resource_type: &str,
    action: crate::authorization::Action,
) -> Result<(), ApiError> {
    let Some(db) = state.db.as_ref() else {
        return authz.require(
            action,
            &crate::authorization::Resource::new(resource_type)
                .with_id(target)
                .in_any_org(),
        );
    };
    let row =
        sqlx::query("SELECT is_service_account FROM users WHERE id = $1 AND deleted_at IS NULL")
            .bind(target)
            .fetch_optional(db)
            .await
            .map_err(|error| super::internal("load principal", &error))?
            .ok_or_else(|| ApiError::from(libredev_common::Error::not_found()))?;
    let is_service_account: bool = row.get("is_service_account");
    if !is_service_account {
        return authz.require(
            action,
            &crate::authorization::Resource::new(resource_type)
                .with_id(target)
                .in_any_org(),
        );
    }
    let organizations = sqlx::query(
        "SELECT organization_id FROM organization_members WHERE user_id = $1 ORDER BY organization_id",
    )
    .bind(target)
    .fetch_all(db)
    .await
    .map_err(|error| super::internal("load principal organizations", &error))?;
    if organizations.is_empty() {
        return authz.require(
            action,
            &crate::authorization::Resource::new(resource_type).with_id(target),
        );
    }
    for organization in organizations {
        let organization_id: Uuid = organization.get("organization_id");
        authz.require(
            action,
            &crate::authorization::Resource::new(resource_type)
                .with_id(target)
                .in_org(organization_id),
        )?;
    }
    Ok(())
}

fn username_error(username: &str) -> Option<&'static str> {
    if username.is_empty()
        || username.len() > 64
        || !username
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
    {
        Some("use 1-64 letters, digits, dashes, or underscores")
    } else {
        None
    }
}

/// Escape `LIKE`/`ILIKE` wildcards so user input matches literally.
fn escape_like(raw: &str) -> String {
    let mut escaped = String::with_capacity(raw.len());
    for character in raw.chars() {
        if matches!(character, '\\' | '%' | '_') {
            escaped.push('\\');
        }
        escaped.push(character);
    }
    escaped
}

fn is_unique_violation(error: &sqlx::Error) -> bool {
    error
        .as_database_error()
        .is_some_and(|db| db.code().as_deref() == Some("23505"))
}

fn row_error(error: &sqlx::Error) -> ApiError {
    super::internal("decode user row", error)
}

// ---- Template-ACL eligible-principal projections ----
//
// Shared by `templates/sharing.rs` (`GET
// /templates/{id}/permissions/principals`). These are NOT user-directory
// reads: the caller's authority is the template's `update` action (plus the
// `template:manage` token scope), never `read` on the `user` resource type,
// and the organization comes from the template row — the request carries no
// organization parameter, so a picker query can never widen past the
// template's own tenant. Every row satisfies `acl::principal_is_eligible`,
// so anything the picker shows is grantable.

/// Restricted user projection: active, non-deleted, non-system users with a
/// membership row in `$1` (the template's organization), keyset-paged by
/// `id` (uuidv7 creation order). The projection is id + handle + full name
/// only — email, activity timestamps, login type, role, and membership
/// columns never leave the database. The search binds `$2` against username
/// and full name, deliberately never email, so enumeration-by-email is not
/// a side effect of sharing UI.
const ELIGIBLE_MEMBERS_SQL: &str = "SELECT id, username AS name, name AS display_name \
     FROM users \
    WHERE deleted_at IS NULL AND NOT is_system AND status = 'active' \
      AND EXISTS (SELECT 1 FROM organization_members om \
                   WHERE om.user_id = users.id AND om.organization_id = $1) \
      AND ($2::text IS NULL OR username ILIKE $2 OR name ILIKE $2) \
      AND ($3::uuid IS NULL OR id > $3) \
    ORDER BY id \
    LIMIT $4";

/// Restricted group projection: live groups owned by `$1` (the template's
/// organization), keyset-paged by `id`. Quota and audit columns are never
/// selected; the search covers name and display name.
const ELIGIBLE_GROUPS_SQL: &str = "SELECT id, name, display_name \
     FROM groups \
    WHERE deleted_at IS NULL AND organization_id = $1 \
      AND ($2::text IS NULL OR name ILIKE $2 OR display_name ILIKE $2) \
      AND ($3::uuid IS NULL OR id > $3) \
    ORDER BY id \
    LIMIT $4";

/// The bind-ready `ILIKE` pattern for a picker search term: trimmed,
/// wildcard-escaped, and wrapped; blank input means "no filter" (`None`).
/// Length validation is the route's (it answers the spec-17 envelope);
/// this owns the escaping so both kinds share one rule.
pub fn discovery_pattern(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    Some(format!("%{}%", escape_like(trimmed)))
}

/// First `limit + 1` grantable member rows of `organization_id` (the extra
/// row is the caller's has-more probe; it never leaves the handler).
///
/// # Errors
///
/// Returns the lane's internal envelope on storage failure.
pub async fn search_active_members(
    pool: &PgPool,
    organization_id: Uuid,
    pattern: Option<&str>,
    after: Option<Uuid>,
    limit: i64,
) -> Result<Vec<EligiblePrincipal>, ApiError> {
    let rows = sqlx::query(ELIGIBLE_MEMBERS_SQL)
        .bind(organization_id)
        .bind(pattern)
        .bind(after)
        .bind(limit)
        .fetch_all(pool)
        .await
        .map_err(|error| super::internal("search eligible members", &error))?;
    decode_principals(rows, TemplatePrincipalKind::User, "eligible member")
}

/// First `limit + 1` grantable group rows of `organization_id`.
///
/// # Errors
///
/// Returns the lane's internal envelope on storage failure.
pub async fn search_org_groups(
    pool: &PgPool,
    organization_id: Uuid,
    pattern: Option<&str>,
    after: Option<Uuid>,
    limit: i64,
) -> Result<Vec<EligiblePrincipal>, ApiError> {
    let rows = sqlx::query(ELIGIBLE_GROUPS_SQL)
        .bind(organization_id)
        .bind(pattern)
        .bind(after)
        .bind(limit)
        .fetch_all(pool)
        .await
        .map_err(|error| super::internal("search eligible groups", &error))?;
    decode_principals(rows, TemplatePrincipalKind::Group, "eligible group")
}

fn decode_principals(
    rows: Vec<sqlx::postgres::PgRow>,
    kind: TemplatePrincipalKind,
    context: &str,
) -> Result<Vec<EligiblePrincipal>, ApiError> {
    let mut principals = Vec::with_capacity(rows.len());
    for row in rows {
        principals.push(EligiblePrincipal {
            principal_type: kind,
            principal_id: row
                .try_get("id")
                .map_err(|error| super::internal(&format!("decode {context} id"), &error))?,
            name: row
                .try_get("name")
                .map_err(|error| super::internal(&format!("decode {context} name"), &error))?,
            display_name: row.try_get("display_name").map_err(|error| {
                super::internal(&format!("decode {context} display name"), &error)
            })?,
        });
    }
    Ok(principals)
}

#[cfg(test)]
mod discovery_tests {
    use super::*;

    #[test]
    fn member_projection_is_active_only_org_bound_and_field_restricted() {
        let sql = ELIGIBLE_MEMBERS_SQL.to_lowercase();
        // Active-only and tenant-bound: the organization is always the
        // bound template org, and only live active members qualify.
        assert!(sql.contains("status = 'active'"), "{sql}");
        assert!(sql.contains("deleted_at is null"), "{sql}");
        assert!(sql.contains("not is_system"), "{sql}");
        assert!(
            sql.contains("organization_members om") && sql.contains("om.organization_id = $1"),
            "membership must be bound to the template's organization: {sql}"
        );
        // Keyset pagination in creation order.
        assert!(
            sql.contains("id > $3") && sql.contains("order by id"),
            "{sql}"
        );
        // Restricted projection: only id/handle/display-name may be read,
        // and the search never touches the sensitive columns.
        assert!(sql.contains("username as name"), "{sql}");
        assert!(sql.contains("name as display_name"), "{sql}");
        for sensitive in ["email", "last_seen_at", "avatar_url", "login_type", "role"] {
            assert!(
                !sql.contains(sensitive),
                "projection leaks {sensitive}: {sql}"
            );
        }
    }

    #[test]
    fn group_projection_is_live_org_bound_and_field_restricted() {
        let sql = ELIGIBLE_GROUPS_SQL.to_lowercase();
        assert!(sql.contains("deleted_at is null"), "{sql}");
        assert!(
            sql.contains("organization_id = $1"),
            "groups must be bound to the template's organization: {sql}"
        );
        assert!(
            sql.contains("id > $3") && sql.contains("order by id"),
            "{sql}"
        );
        for sensitive in ["quota_allowance", "avatar_url", "created_at", "updated_at"] {
            assert!(
                !sql.contains(sensitive),
                "projection leaks {sensitive}: {sql}"
            );
        }
    }

    #[test]
    fn discovery_pattern_trims_escapes_and_drops_blanks() {
        assert_eq!(discovery_pattern("   "), None);
        assert_eq!(discovery_pattern(""), None);
        assert_eq!(
            discovery_pattern("  ali%ce_  "),
            Some("%ali\\%ce\\_%".to_owned())
        );
    }
}
