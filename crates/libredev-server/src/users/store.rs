//! SQL for the users, organizations, and groups surfaces.
//!
//! Every statement is org-scoped where the schema allows it: member, role,
//! and group reads/writes qualify by `organization_id`, matching the
//! lane rule that no query crosses organizations. Static statements go
//! through `sqlx::query`; runtime-composed statements wrap the string in
//! `sqlx::AssertSqlSafe` (all interpolated fragments are lane-built, never
//! user input).

use chrono::{DateTime, Utc};
use sqlx::{PgConnection, PgPool, Row};
use uuid::Uuid;

use crate::ApiError;

use super::model::{OrganizationResponse, RoleGrantResponse, RoleResponse};
use super::{internal, not_found, unique_conflict, validation};

/// Org-scope role assignment for a user.
#[derive(Debug, Clone)]
pub(crate) struct AssignedRole {
    /// `roles.id`.
    pub id: Uuid,
    /// `roles.name`.
    pub name: String,
    /// `roles.display_name`.
    #[allow(dead_code)] // hydrated for the roles response surface
    pub display_name: String,
    /// `roles.organization_id`; `None` for site-scope roles.
    pub organization_id: Option<Uuid>,
}

/// The mutable profile columns of a live user row (plus what the guards
/// and audit snapshots need).
#[derive(Debug, Clone)]
pub(crate) struct UserRow {
    /// `users.username`.
    pub username: String,
    /// `users.email`.
    pub email: String,
    /// `users.name`.
    #[allow(dead_code)] // hydrated for the user-profile response surface
    pub name: String,
    /// `users.avatar_url`.
    #[allow(dead_code)] // hydrated for the user-profile response surface
    pub avatar_url: String,
    /// `users.status` as stored text.
    pub status: String,
    /// `users.hashed_password`; the PHC string as UTF-8 bytes.
    pub hashed_password: Option<Vec<u8>>,
    /// `users.login_type` (`password`, `oidc`, `none`, ...).
    pub login_type: String,
    /// `users.is_service_account`.
    pub is_service_account: bool,
}

/// One member row of an organization read or listing.
pub(crate) struct MemberRow {
    /// `organization_members.created_at`.
    pub joined_at: DateTime<Utc>,
    /// `users.id`.
    pub user_id: Uuid,
    /// Org-scope role names assigned within this organization.
    pub roles: Vec<String>,
}

/// Resolve a `{user}` path segment: an explicit id first, then a
/// case-insensitive username lookup among live rows.
pub(crate) async fn resolve_user_id(pool: &PgPool, raw: &str) -> Result<Uuid, ApiError> {
    if let Ok(id) = raw.parse::<Uuid>() {
        let row = sqlx::query("SELECT id FROM users WHERE id = $1 AND deleted_at IS NULL")
            .bind(id)
            .fetch_optional(pool)
            .await
            .map_err(|error| internal("resolve user id", &error))?;
        return row.map(|row| row.get("id")).ok_or_else(not_found);
    }
    let row = sqlx::query(
        "SELECT id FROM users WHERE lower(username) = lower($1) AND deleted_at IS NULL",
    )
    .bind(raw)
    .fetch_optional(pool)
    .await
    .map_err(|error| internal("resolve user username", &error))?;
    row.map(|row| row.get("id")).ok_or_else(not_found)
}

/// Load the profile columns of a live user.
pub(crate) async fn fetch_user_row(pool: &PgPool, user_id: Uuid) -> Result<UserRow, ApiError> {
    let row = sqlx::query(
        "SELECT username, email, name, avatar_url, status::text AS status, hashed_password,
                login_type, is_service_account
         FROM users WHERE id = $1 AND deleted_at IS NULL",
    )
    .bind(user_id)
    .fetch_optional(pool)
    .await
    .map_err(|error| internal("fetch user", &error))?
    .ok_or_else(not_found)?;
    Ok(UserRow {
        username: row.get("username"),
        email: row.get("email"),
        name: row.get("name"),
        avatar_url: row.get("avatar_url"),
        status: row.get("status"),
        hashed_password: row.get("hashed_password"),
        login_type: row.get("login_type"),
        is_service_account: row.get("is_service_account"),
    })
}

/// True when another live user already owns `username` or `email`.
/// Preflight only; the unique indexes remain the race guard.
pub(crate) async fn find_taken_field(
    pool: &PgPool,
    username: Option<&str>,
    email: Option<&str>,
    except: Uuid,
) -> Result<Option<&'static str>, ApiError> {
    if let Some(username) = username {
        let row: bool = sqlx::query(
            "SELECT EXISTS (SELECT 1 FROM users WHERE lower(username) = lower($1) \
             AND id <> $2 AND deleted_at IS NULL) AS taken",
        )
        .bind(username)
        .bind(except)
        .fetch_one(pool)
        .await
        .map_err(|error| internal("username uniqueness", &error))?
        .get("taken");
        if row {
            return Ok(Some("username"));
        }
    }
    if let Some(email) = email.filter(|email| !email.is_empty()) {
        let row: bool = sqlx::query(
            "SELECT EXISTS (SELECT 1 FROM users WHERE lower(email) = lower($1) \
             AND id <> $2 AND deleted_at IS NULL AND email <> '') AS taken",
        )
        .bind(email)
        .bind(except)
        .fetch_one(pool)
        .await
        .map_err(|error| internal("email uniqueness", &error))?
        .get("taken");
        if row {
            return Ok(Some("email"));
        }
    }
    Ok(None)
}

/// Insert a new user; returns the generated id.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn insert_user(
    conn: &mut PgConnection,
    username: &str,
    email: &str,
    name: &str,
    hashed_password: Option<&[u8]>,
    status: &str,
    login_type: &str,
    is_service_account: bool,
) -> Result<Uuid, ApiError> {
    let row = sqlx::query(
        "INSERT INTO users (username, email, name, hashed_password, status, login_type, is_service_account) \
         VALUES ($1, $2, $3, $4, $5::user_status, $6, $7) RETURNING id",
    )
    .bind(username)
    .bind(email)
    .bind(name)
    .bind(hashed_password)
    .bind(status)
    .bind(login_type)
    .bind(is_service_account)
    .fetch_one(&mut *conn)
    .await
    .map_err(|error| {
        unique_conflict(&error, "username or email")
            .unwrap_or_else(|| internal("insert user", &error))
    })?;
    Ok(row.get("id"))
}

/// Append the append-only status trail row.
pub(crate) async fn insert_status_change(
    conn: &mut PgConnection,
    user_id: Uuid,
    status: &str,
) -> Result<(), ApiError> {
    sqlx::query(
        "INSERT INTO user_status_changes (user_id, new_status) VALUES ($1, $2::user_status)",
    )
    .bind(user_id)
    .bind(status)
    .execute(&mut *conn)
    .await
    .map_err(|error| internal("insert status change", &error))?;
    Ok(())
}

/// Replace the live status; errors as not-found when the row is gone.
pub(crate) async fn update_user_status(
    conn: &mut PgConnection,
    user_id: Uuid,
    status: &str,
) -> Result<(), ApiError> {
    let updated = sqlx::query(
        "UPDATE users SET status = $2::user_status, updated_at = now() \
         WHERE id = $1 AND deleted_at IS NULL",
    )
    .bind(user_id)
    .bind(status)
    .execute(&mut *conn)
    .await
    .map_err(|error| internal("update user status", &error))?
    .rows_affected();
    if updated == 0 {
        return Err(not_found());
    }
    Ok(())
}

/// COALESCE-style profile patch; `None` keeps, `Some("")` clears.
pub(crate) async fn update_user_profile(
    conn: &mut PgConnection,
    user_id: Uuid,
    username: Option<&str>,
    email: Option<&str>,
    name: Option<&str>,
    avatar_url: Option<&str>,
) -> Result<(), ApiError> {
    let updated = sqlx::query(
        "UPDATE users SET username = COALESCE($2, username), email = COALESCE($3, email), \
         name = COALESCE($4, name), avatar_url = COALESCE($5, avatar_url), updated_at = now() \
         WHERE id = $1 AND deleted_at IS NULL",
    )
    .bind(user_id)
    .bind(username)
    .bind(email)
    .bind(name)
    .bind(avatar_url)
    .execute(&mut *conn)
    .await
    .map_err(|error| internal("update user profile", &error))?
    .rows_affected();
    if updated == 0 {
        return Err(not_found());
    }
    Ok(())
}

/// Store a new password hash (PHC string bytes).
pub(crate) async fn set_password(
    conn: &mut PgConnection,
    user_id: Uuid,
    hashed_password: &[u8],
) -> Result<(), ApiError> {
    let updated = sqlx::query(
        "UPDATE users SET hashed_password = $2, updated_at = now() \
         WHERE id = $1 AND deleted_at IS NULL AND NOT is_service_account",
    )
    .bind(user_id)
    .bind(hashed_password)
    .execute(&mut *conn)
    .await
    .map_err(|error| internal("set password", &error))?
    .rows_affected();
    if updated == 0 {
        return Err(not_found());
    }
    Ok(())
}

/// Soft-delete the user row; returns `false` when already gone.
pub(crate) async fn soft_delete_user(
    conn: &mut PgConnection,
    user_id: Uuid,
) -> Result<bool, ApiError> {
    let updated = sqlx::query(
        "UPDATE users SET deleted_at = now(), updated_at = now() \
         WHERE id = $1 AND deleted_at IS NULL",
    )
    .bind(user_id)
    .execute(&mut *conn)
    .await
    .map_err(|error| internal("soft delete user", &error))?
    .rows_affected();
    Ok(updated > 0)
}

/// Drop every role assignment, preferring an organization filter when the
/// operation is org-scoped.
pub(crate) async fn delete_role_assignments(
    conn: &mut PgConnection,
    user_id: Uuid,
    organization_id: Option<Uuid>,
) -> Result<(), ApiError> {
    let mut sql = String::from("DELETE FROM role_assignments WHERE user_id = $1");
    if organization_id.is_some() {
        sql.push_str(" AND organization_id = $2");
    }
    let mut query = sqlx::query(sqlx::AssertSqlSafe(sql)).bind(user_id);
    if let Some(organization_id) = organization_id {
        query = query.bind(organization_id);
    }
    query
        .execute(&mut *conn)
        .await
        .map_err(|error| internal("delete role assignments", &error))?;
    Ok(())
}

/// Remove the user from every group (hard delete; `group_members` has no
/// tombstone column).
pub(crate) async fn delete_group_memberships(
    conn: &mut PgConnection,
    user_id: Uuid,
) -> Result<(), ApiError> {
    sqlx::query("DELETE FROM group_members WHERE user_id = $1")
        .bind(user_id)
        .execute(&mut *conn)
        .await
        .map_err(|error| internal("delete group memberships", &error))?;
    Ok(())
}

pub(crate) async fn delete_organization_membership(
    conn: &mut PgConnection,
    organization_id: Uuid,
    user_id: Uuid,
) -> Result<bool, ApiError> {
    let deleted =
        sqlx::query("DELETE FROM organization_members WHERE organization_id = $1 AND user_id = $2")
            .bind(organization_id)
            .bind(user_id)
            .execute(&mut *conn)
            .await
            .map_err(|error| internal("delete organization membership", &error))?
            .rows_affected();
    Ok(deleted > 0)
}

/// Hard-revoke outstanding session tokens (durable store side).
pub(crate) async fn revoke_api_keys(
    conn: &mut PgConnection,
    user_id: Uuid,
) -> Result<(), ApiError> {
    sqlx::query(
        "UPDATE api_keys SET revoked_at = now(), updated_at = now() \
         WHERE user_id = $1 AND revoked_at IS NULL",
    )
    .bind(user_id)
    .execute(&mut *conn)
    .await
    .map_err(|error| internal("revoke api keys", &error))?;
    Ok(())
}

/// Non-prebuild live workspaces owned by the user (delete guard).
pub(crate) async fn count_live_workspaces(pool: &PgPool, user_id: Uuid) -> Result<i64, ApiError> {
    let row = sqlx::query(
        "SELECT count(*) AS total FROM workspaces \
         WHERE owner_id = $1 AND deleted_at IS NULL AND is_prebuild = false",
    )
    .bind(user_id)
    .fetch_one(pool)
    .await
    .map_err(|error| internal("count live workspaces", &error))?;
    Ok(row.get("total"))
}

/// True when the user holds the site-scope `owner` role (suspend guard).
pub(crate) async fn has_site_owner_role(pool: &PgPool, user_id: Uuid) -> Result<bool, ApiError> {
    let row = sqlx::query(
        "SELECT EXISTS (SELECT 1 FROM role_assignments ra \
         JOIN roles r ON r.id = ra.role_id \
         WHERE ra.user_id = $1 AND r.deleted_at IS NULL \
           AND r.organization_id IS NULL AND lower(r.name) = 'owner') AS owned",
    )
    .bind(user_id)
    .fetch_one(pool)
    .await
    .map_err(|error| internal("owner role lookup", &error))?;
    Ok(row.get("owned"))
}

/// All live roles assigned to a user (site and org scope together).
pub(crate) async fn roles_for_user(
    pool: &PgPool,
    user_id: Uuid,
) -> Result<Vec<AssignedRole>, ApiError> {
    let rows = sqlx::query(
        "SELECT r.id, r.name, r.display_name, r.organization_id \
         FROM role_assignments ra \
         JOIN roles r ON r.id = ra.role_id \
         WHERE ra.user_id = $1 AND r.deleted_at IS NULL \
         ORDER BY r.name",
    )
    .bind(user_id)
    .fetch_all(pool)
    .await
    .map_err(|error| internal("roles for user", &error))?;
    Ok(rows
        .into_iter()
        .map(|row| AssignedRole {
            id: row.get("id"),
            name: row.get("name"),
            display_name: row.get("display_name"),
            organization_id: row.get("organization_id"),
        })
        .collect())
}

/// Look up live roles by name within one scope: `organization_id = None`
/// searches site-scope roles, `Some(org)` searches that org's roles.
/// Returns `Err` naming the first unknown or out-of-scope role.
pub(crate) async fn resolve_role_names(
    pool: &PgPool,
    names: &[String],
    organization_id: Option<Uuid>,
) -> Result<Vec<AssignedRole>, ApiError> {
    let mut resolved = Vec::with_capacity(names.len());
    for name in names {
        let row = sqlx::query(
            "SELECT id, name, display_name, organization_id FROM roles \
             WHERE lower(name) = lower($1) AND deleted_at IS NULL \
               AND ((($2::uuid IS NULL) AND organization_id IS NULL) \
                    OR organization_id = $2)",
        )
        .bind(name)
        .bind(organization_id)
        .fetch_optional(pool)
        .await
        .map_err(|error| internal("resolve role", &error))?;
        let Some(row) = row else {
            let scope = if organization_id.is_some() {
                "organization role"
            } else {
                "site role"
            };
            return Err(validation(
                "roles",
                format!("unknown {scope} {:?}", name.as_str()),
            ));
        };
        resolved.push(AssignedRole {
            id: row.get("id"),
            name: row.get("name"),
            display_name: row.get("display_name"),
            organization_id: row.get("organization_id"),
        });
    }
    Ok(resolved)
}

pub(crate) async fn assign_role(
    conn: &mut PgConnection,
    role_id: Uuid,
    user_id: Uuid,
    organization_id: Uuid,
) -> Result<(), ApiError> {
    sqlx::query(
        "INSERT INTO role_assignments (role_id, user_id, organization_id) \
         VALUES ($1, $2, $3) ON CONFLICT DO NOTHING",
    )
    .bind(role_id)
    .bind(user_id)
    .bind(organization_id)
    .execute(&mut *conn)
    .await
    .map_err(|error| internal("assign role", &error))?;
    Ok(())
}

/// The role catalog: live roles with their grant statements, optionally
/// limited to one scope (`None` returns every scope).
pub(crate) async fn list_roles(
    pool: &PgPool,
    organization_id: Option<Uuid>,
) -> Result<Vec<RoleResponse>, ApiError> {
    let rows = sqlx::query(
        "SELECT r.id, r.name, r.display_name, r.organization_id, r.is_system, \
                rg.level, rg.effect, rg.resource_type, rg.action \
         FROM roles r \
         LEFT JOIN role_grants rg ON rg.role_id = r.id \
         WHERE r.deleted_at IS NULL \
           AND ($1::uuid IS NULL OR r.organization_id = $1) \
         ORDER BY r.name, rg.level, rg.resource_type, rg.action",
    )
    .bind(organization_id)
    .fetch_all(pool)
    .await
    .map_err(|error| internal("list roles", &error))?;
    let mut roles: Vec<RoleResponse> = Vec::new();
    for row in rows {
        let id: Uuid = row.get("id");
        let grant = row
            .try_get::<String, _>("level")
            .ok()
            .map(|level| RoleGrantResponse {
                level,
                effect: row.get("effect"),
                resource_type: row.get("resource_type"),
                action: row.get("action"),
            });
        if let Some(existing) = roles.iter_mut().find(|role| role.id == id) {
            if let Some(grant) = grant {
                existing.grants.push(grant);
            }
            continue;
        }
        roles.push(RoleResponse {
            id,
            name: row.get("name"),
            display_name: row.get("display_name"),
            organization_id: row.get("organization_id"),
            is_system: row.get("is_system"),
            grants: grant.into_iter().collect(),
        });
    }
    Ok(roles)
}

/// Live organizations, newest last.
pub(crate) async fn list_organizations(
    pool: &PgPool,
) -> Result<Vec<OrganizationResponse>, ApiError> {
    let rows = sqlx::query(
        "SELECT id, name, display_name, description, icon, is_default, default_member_roles, \
                created_at, updated_at \
         FROM organizations WHERE deleted_at IS NULL ORDER BY created_at, name",
    )
    .fetch_all(pool)
    .await
    .map_err(|error| internal("list organizations", &error))?;
    Ok(rows.into_iter().map(org_from_row).collect())
}

/// Live organizations a user belongs to, via `organization_members`.
pub(crate) async fn list_organizations_for_user(
    pool: &PgPool,
    user_id: Uuid,
) -> Result<Vec<OrganizationResponse>, ApiError> {
    let rows = sqlx::query(
        "SELECT o.id, o.name, o.display_name, o.description, o.icon, o.is_default, \
                o.default_member_roles, o.created_at, o.updated_at \
         FROM organization_members om \
         JOIN organizations o ON o.id = om.organization_id AND o.deleted_at IS NULL \
         WHERE om.user_id = $1 ORDER BY o.created_at, o.name",
    )
    .bind(user_id)
    .fetch_all(pool)
    .await
    .map_err(|error| internal("list user organizations", &error))?;
    Ok(rows.into_iter().map(org_from_row).collect())
}

/// Resolve an `{organization}` segment: id first, then exact name.
pub(crate) async fn resolve_organization(
    pool: &PgPool,
    raw: &str,
) -> Result<OrganizationResponse, ApiError> {
    let (sql, bind_id, bind_name) = if raw.parse::<Uuid>().is_ok() {
        (
            "SELECT id, name, display_name, description, icon, is_default, default_member_roles, \
             created_at, updated_at FROM organizations \
             WHERE id = $1 AND deleted_at IS NULL",
            Some(raw),
            None,
        )
    } else {
        (
            "SELECT id, name, display_name, description, icon, is_default, default_member_roles, \
             created_at, updated_at FROM organizations \
             WHERE lower(name) = lower($1) AND deleted_at IS NULL",
            None,
            Some(raw),
        )
    };
    let mut query = sqlx::query(sqlx::AssertSqlSafe(sql));
    if let Some(raw) = bind_id {
        debug_assert!(raw.parse::<Uuid>().is_ok());
        query = query.bind(raw.parse::<Uuid>().unwrap_or(Uuid::nil()));
    } else {
        query = query.bind(bind_name.unwrap_or_default());
    }
    let row = query
        .fetch_optional(pool)
        .await
        .map_err(|error| internal("resolve organization", &error))?
        .ok_or_else(not_found)?;
    Ok(org_from_row(row))
}

pub(crate) async fn insert_organization(
    conn: &mut PgConnection,
    name: &str,
    display_name: &str,
    description: &str,
    icon: &str,
) -> Result<Uuid, ApiError> {
    let row = sqlx::query(
        "INSERT INTO organizations (name, display_name, description, icon) \
         VALUES ($1, $2, $3, $4) RETURNING id",
    )
    .bind(name)
    .bind(display_name)
    .bind(description)
    .bind(icon)
    .fetch_one(&mut *conn)
    .await
    .map_err(|error| {
        unique_conflict(&error, "name").unwrap_or_else(|| internal("insert organization", &error))
    })?;
    Ok(row.get("id"))
}

#[allow(clippy::too_many_arguments, clippy::option_option)]
pub(crate) async fn update_organization(
    conn: &mut PgConnection,
    organization_id: Uuid,
    name: Option<&str>,
    display_name: Option<&str>,
    description: Option<&str>,
    icon: Option<&str>,
    // `None` preserves the stored default-member-role set; `Some(list)`
    // replaces it whole (`Some(vec![])` clears it). The presence flag is
    // explicit because a SQL `COALESCE` cannot express "write the empty
    // array" — same shape as the group credit allowance knob.
    default_member_roles: Option<&[String]>,
) -> Result<(), ApiError> {
    let defaults_present = default_member_roles.is_some();
    let defaults_value = default_member_roles.unwrap_or_default().to_vec();
    let updated = sqlx::query(
        "UPDATE organizations SET name = COALESCE($2, name), \
         display_name = COALESCE($3, display_name), \
         description = COALESCE($4, description), icon = COALESCE($5, icon), \
         default_member_roles = CASE WHEN $6::boolean THEN $7::text[] \
         ELSE default_member_roles END, \
         updated_at = now() WHERE id = $1 AND deleted_at IS NULL",
    )
    .bind(organization_id)
    .bind(name)
    .bind(display_name)
    .bind(description)
    .bind(icon)
    .bind(defaults_present)
    .bind(defaults_value)
    .execute(&mut *conn)
    .await
    .map_err(|error| internal("update organization", &error))?
    .rows_affected();
    if updated == 0 {
        return Err(not_found());
    }
    Ok(())
}

/// Reject names that do not name a live role inside `organization_id`,
/// reporting the failing entry under `field` (the PATCH wire vocabulary).
/// Mirrors [`resolve_role_names`] matching: case-insensitive name, live
/// row, organization scope only — site-scope roles never qualify.
pub(crate) async fn require_org_role_names(
    pool: &PgPool,
    organization_id: Uuid,
    names: &[String],
    field: &str,
) -> Result<(), ApiError> {
    for name in names {
        let row = sqlx::query(
            "SELECT EXISTS (SELECT 1 FROM roles \
             WHERE lower(name) = lower($1) AND deleted_at IS NULL \
               AND organization_id = $2) AS live",
        )
        .bind(name)
        .bind(organization_id)
        .fetch_one(pool)
        .await
        .map_err(|error| internal("check organization role", &error))?;
        let live: bool = row.get("live");
        if !live {
            return Err(validation(
                field,
                format!("unknown organization role {:?}", name.as_str()),
            ));
        }
    }
    Ok(())
}

pub(crate) async fn delete_organization(
    conn: &mut PgConnection,
    organization_id: Uuid,
) -> Result<(), ApiError> {
    let updated = sqlx::query(
        "UPDATE organizations SET deleted_at = now(), updated_at = now() \
         WHERE id = $1 AND deleted_at IS NULL",
    )
    .bind(organization_id)
    .execute(&mut *conn)
    .await
    .map_err(|error| internal("delete organization", &error))?
    .rows_affected();
    if updated == 0 {
        return Err(not_found());
    }
    Ok(())
}

pub(crate) async fn organization_member_count(
    pool: &PgPool,
    organization_id: Uuid,
) -> Result<i64, ApiError> {
    let row = sqlx::query(
        "SELECT count(*) AS total FROM organization_members om \
         JOIN users u ON u.id = om.user_id AND u.deleted_at IS NULL \
         WHERE om.organization_id = $1",
    )
    .bind(organization_id)
    .fetch_one(pool)
    .await
    .map_err(|error| internal("count organization members", &error))?;
    Ok(row.get("total"))
}

pub(crate) async fn organization_workspace_count(
    pool: &PgPool,
    organization_id: Uuid,
) -> Result<i64, ApiError> {
    let row = sqlx::query(
        "SELECT count(*) AS total FROM workspaces \
         WHERE organization_id = $1 AND deleted_at IS NULL AND is_prebuild = false",
    )
    .bind(organization_id)
    .fetch_one(pool)
    .await
    .map_err(|error| internal("count organization workspaces", &error))?;
    Ok(row.get("total"))
}

pub(crate) async fn default_organization_id(pool: &PgPool) -> Result<Option<Uuid>, ApiError> {
    let row = sqlx::query("SELECT id FROM organizations WHERE is_default AND deleted_at IS NULL")
        .fetch_optional(pool)
        .await
        .map_err(|error| internal("default organization", &error))?;
    Ok(row.map(|row| row.get("id")))
}

/// `INSERT ... ON CONFLICT DO NOTHING`; `true` when the row is new.
pub(crate) async fn add_organization_member(
    conn: &mut PgConnection,
    organization_id: Uuid,
    user_id: Uuid,
) -> Result<bool, ApiError> {
    let inserted = sqlx::query(
        "INSERT INTO organization_members (organization_id, user_id) VALUES ($1, $2) \
         ON CONFLICT (user_id, organization_id) DO NOTHING RETURNING user_id",
    )
    .bind(organization_id)
    .bind(user_id)
    .fetch_optional(&mut *conn)
    .await
    .map_err(|error| internal("add organization member", &error))?;
    Ok(inserted.is_some())
}

pub(crate) async fn organization_has_member(
    pool: &PgPool,
    organization_id: Uuid,
    user_id: Uuid,
) -> Result<bool, ApiError> {
    let row = sqlx::query(
        "SELECT EXISTS (SELECT 1 FROM organization_members \
         WHERE organization_id = $1 AND user_id = $2) AS present",
    )
    .bind(organization_id)
    .bind(user_id)
    .fetch_one(pool)
    .await
    .map_err(|error| internal("organization membership", &error))?;
    Ok(row.get("present"))
}

/// One live organization member with their in-org role names. The
/// organization and user predicates are both required so a user who belongs
/// to another organization is indistinguishable from an unknown membership.
pub(crate) async fn fetch_organization_member(
    pool: &PgPool,
    organization_id: Uuid,
    user_id: Uuid,
) -> Result<MemberRow, ApiError> {
    let row = sqlx::query(
        "SELECT om.user_id, om.created_at, \
                COALESCE(\
                    (SELECT array_agg(r.name ORDER BY r.name) \
                     FROM role_assignments ra JOIN roles r ON r.id = ra.role_id \
                     WHERE ra.user_id = om.user_id AND ra.organization_id = om.organization_id \
                       AND r.organization_id = om.organization_id AND r.deleted_at IS NULL), \
                    ARRAY[]::text[]) AS roles \
         FROM organization_members om \
         JOIN users u ON u.id = om.user_id AND u.deleted_at IS NULL \
         WHERE om.organization_id = $1 AND om.user_id = $2",
    )
    .bind(organization_id)
    .bind(user_id)
    .fetch_optional(pool)
    .await
    .map_err(|error| internal("fetch organization member", &error))?
    .ok_or_else(not_found)?;
    Ok(MemberRow {
        joined_at: row.get("created_at"),
        user_id: row.get("user_id"),
        roles: row.get("roles"),
    })
}

/// Members of one organization with their in-org role names, joined at the
/// newest end. Only live users appear.
pub(crate) async fn list_organization_members(
    pool: &PgPool,
    organization_id: Uuid,
) -> Result<Vec<MemberRow>, ApiError> {
    let rows = sqlx::query(
        "SELECT om.user_id, om.created_at, \
                COALESCE(\
                    (SELECT array_agg(r.name ORDER BY r.name) \
                     FROM role_assignments ra JOIN roles r ON r.id = ra.role_id \
                     WHERE ra.user_id = om.user_id AND ra.organization_id = om.organization_id \
                       AND r.organization_id = om.organization_id AND r.deleted_at IS NULL), \
                    ARRAY[]::text[]) AS roles \
         FROM organization_members om \
         JOIN users u ON u.id = om.user_id AND u.deleted_at IS NULL \
         WHERE om.organization_id = $1 \
         ORDER BY om.created_at, om.user_id",
    )
    .bind(organization_id)
    .fetch_all(pool)
    .await
    .map_err(|error| internal("list organization members", &error))?;
    Ok(rows
        .into_iter()
        .map(|row| MemberRow {
            joined_at: row.get("created_at"),
            user_id: row.get("user_id"),
            roles: row.get("roles"),
        })
        .collect())
}

pub(crate) async fn organization_has_group_name(
    pool: &PgPool,
    organization_id: Uuid,
    name: &str,
) -> Result<bool, ApiError> {
    let row = sqlx::query(
        "SELECT EXISTS (SELECT 1 FROM groups WHERE organization_id = $1 \
         AND lower(name) = lower($2) AND deleted_at IS NULL) AS taken",
    )
    .bind(organization_id)
    .bind(name)
    .fetch_one(pool)
    .await
    .map_err(|error| internal("group name uniqueness", &error))?;
    Ok(row.get("taken"))
}

pub(crate) async fn insert_group(
    conn: &mut PgConnection,
    organization_id: Uuid,
    name: &str,
    display_name: &str,
    avatar_url: &str,
    quota_allowance_credits: Option<i64>,
    quota_allowance_ms: Option<i64>,
) -> Result<Uuid, ApiError> {
    let row = sqlx::query(
        "INSERT INTO groups
             (organization_id, name, display_name, avatar_url,
              quota_allowance_credits, quota_allowance_ms)
         VALUES ($1, $2, $3, $4, $5, COALESCE($6, 0)) RETURNING id",
    )
    .bind(organization_id)
    .bind(name)
    .bind(display_name)
    .bind(avatar_url)
    .bind(quota_allowance_credits)
    .bind(quota_allowance_ms)
    .fetch_one(&mut *conn)
    .await
    .map_err(|error| {
        unique_conflict(&error, "group name in this organization")
            .unwrap_or_else(|| internal("insert group", &error))
    })?;
    Ok(row.get("id"))
}

#[allow(clippy::option_option)]
pub(crate) async fn update_group(
    conn: &mut PgConnection,
    group_id: Uuid,
    name: Option<&str>,
    display_name: Option<&str>,
    avatar_url: Option<&str>,
    quota_allowance_ms: Option<i64>,
    // Outer `None` preserves the stored credit allowance. `Some(None)`
    // clears it; `Some(Some(value))` stores the supplied value, including 0.
    quota_allowance_credits: Option<Option<i64>>,
) -> Result<(), ApiError> {
    let credits_present = quota_allowance_credits.is_some();
    let credits_value = quota_allowance_credits.flatten();
    let updated = sqlx::query(
        "UPDATE groups SET name = COALESCE($2, name), display_name = COALESCE($3, display_name), \
         avatar_url = COALESCE($4, avatar_url), quota_allowance_ms = COALESCE($5, quota_allowance_ms), \
         quota_allowance_credits = CASE WHEN $6::boolean THEN $7::bigint \
         ELSE quota_allowance_credits END, \
         updated_at = now() WHERE id = $1 AND deleted_at IS NULL",
    )
    .bind(group_id)
    .bind(name)
    .bind(display_name)
    .bind(avatar_url)
    .bind(quota_allowance_ms)
    .bind(credits_present)
    .bind(credits_value)
    .execute(&mut *conn)
    .await
    .map_err(|error| internal("update group", &error))?
    .rows_affected();
    if updated == 0 {
        return Err(not_found());
    }
    Ok(())
}

/// Soft-delete the group and hard-remove its membership rows.
pub(crate) async fn delete_group(conn: &mut PgConnection, group_id: Uuid) -> Result<(), ApiError> {
    let deleted = sqlx::query(
        "UPDATE groups SET deleted_at = now(), updated_at = now() \
         WHERE id = $1 AND deleted_at IS NULL",
    )
    .bind(group_id)
    .execute(&mut *conn)
    .await
    .map_err(|error| internal("delete group", &error))?
    .rows_affected();
    if deleted == 0 {
        return Err(not_found());
    }
    sqlx::query("DELETE FROM group_members WHERE group_id = $1")
        .bind(group_id)
        .execute(&mut *conn)
        .await
        .map_err(|error| internal("clear group members", &error))?;
    Ok(())
}

/// (owning organization, name) of a live group.
pub(crate) async fn group_scope(pool: &PgPool, group_id: Uuid) -> Result<(Uuid, String), ApiError> {
    let row = sqlx::query(
        "SELECT organization_id, name FROM groups WHERE id = $1 AND deleted_at IS NULL",
    )
    .bind(group_id)
    .fetch_optional(pool)
    .await
    .map_err(|error| internal("group scope", &error))?
    .ok_or_else(not_found)?;
    Ok((row.get("organization_id"), row.get("name")))
}

/// Full group payloads for one organization, or every organization when
/// `organization_id` is `None`.
pub(crate) async fn list_groups(
    pool: &PgPool,
    organization_id: Option<Uuid>,
) -> Result<Vec<super::model::GroupResponse>, ApiError> {
    let rows = sqlx::query(
        "SELECT g.id, g.name, g.display_name, g.avatar_url, g.organization_id, \
                g.source::text AS source, g.quota_allowance_credits, g.quota_allowance_ms, \
                g.created_at, g.updated_at, \
                (SELECT count(*) FROM group_members gm \
                 JOIN users u ON u.id = gm.user_id AND u.deleted_at IS NULL \
                 WHERE gm.group_id = g.id) AS members_count \
         FROM groups g \
         WHERE g.deleted_at IS NULL AND ($1::uuid IS NULL OR g.organization_id = $1) \
         ORDER BY g.name",
    )
    .bind(organization_id)
    .fetch_all(pool)
    .await
    .map_err(|error| internal("list groups", &error))?;
    Ok(rows
        .into_iter()
        .map(|row| super::model::GroupResponse {
            id: row.get("id"),
            name: row.get("name"),
            display_name: row.get("display_name"),
            avatar_url: row.get("avatar_url"),
            organization_id: row.get("organization_id"),
            source: row.get("source"),
            quota_allowance_credits: row.get("quota_allowance_credits"),
            quota_allowance_ms: row.get("quota_allowance_ms"),
            members_count: row.get("members_count"),
            created_at: row.get("created_at"),
            updated_at: row.get("updated_at"),
        })
        .collect())
}

/// Ids of live members of a group who are also live members of
/// `organization_id`.
///
/// Both member reads (`GET /groups/{group}/members` and the replacement
/// response) project through this filter. A legacy `group_members` row that
/// points at a user outside the group's organization — one written before
/// the organization boundary landed — stays in the table until an
/// authorized replacement drops it, but it never projects a full profile
/// here, because the write path would refuse to create such a row today.
pub(crate) async fn group_member_ids_in_organization(
    pool: &PgPool,
    group_id: Uuid,
    organization_id: Uuid,
) -> Result<Vec<Uuid>, ApiError> {
    let rows = sqlx::query(
        "SELECT gm.user_id FROM group_members gm \
         JOIN users u ON u.id = gm.user_id AND u.deleted_at IS NULL \
         JOIN organization_members om ON om.user_id = gm.user_id \
              AND om.organization_id = $2 \
         WHERE gm.group_id = $1 ORDER BY gm.user_id",
    )
    .bind(group_id)
    .bind(organization_id)
    .fetch_all(pool)
    .await
    .map_err(|error| internal("group member ids", &error))?;
    Ok(rows.into_iter().map(|row| row.get("user_id")).collect())
}

/// Lock the live group row (`FOR UPDATE`) and return its owning
/// organization.
///
/// Whole-set membership replacement validates through this lock, so two
/// concurrent replacements on one group queue: the later one validates
/// against the state the earlier one committed instead of racing its own
/// check against it. The organization is re-derived from the authoritative
/// row inside the write transaction, so the validation predicate can never
/// be evaluated against a stale scope read.
pub(crate) async fn lock_group_organization(
    conn: &mut PgConnection,
    group_id: Uuid,
) -> Result<Uuid, ApiError> {
    let row = sqlx::query(
        "SELECT organization_id FROM groups WHERE id = $1 AND deleted_at IS NULL FOR UPDATE",
    )
    .bind(group_id)
    .fetch_optional(&mut *conn)
    .await
    .map_err(|error| internal("lock group", &error))?
    .ok_or_else(not_found)?;
    Ok(row.get("organization_id"))
}

/// Reject an id set that cannot lawfully form a whole group membership in
/// `organization_id`, with the same `users` validation shape as
/// [`require_live_users`].
///
/// The ENTIRE intended final set is validated (for a whole-set replacement
/// that is exactly the distinct requested ids), never merely the additions,
/// so an authorized caller can always clean up a legacy cross-organization
/// row by omitting it. The distinct requested ids are compared against the
/// eligible rows — live users (same liveness rule as
/// [`require_live_users`]: no `deleted_at`) holding an `organization_members`
/// row in `organization_id`, mirroring how the authorization lane requires
/// organization membership at decision time. Eligible organization-membership
/// and user rows are locked `FOR SHARE`, so a concurrent organization
/// membership revocation or user deletion queues behind this transaction
/// instead of slipping between the check and the writes that follow. The
/// caller must hold [`lock_group_organization`] so a concurrent replacement
/// on the same group cannot interleave either.
pub(crate) async fn require_organization_member_ids(
    conn: &mut PgConnection,
    organization_id: Uuid,
    user_ids: &[Uuid],
) -> Result<(), ApiError> {
    let requested: std::collections::HashSet<Uuid> = user_ids.iter().copied().collect();
    if requested.is_empty() {
        return Ok(());
    }
    let rows = sqlx::query(
        "SELECT om.user_id FROM organization_members om \
         JOIN users u ON u.id = om.user_id AND u.deleted_at IS NULL \
         WHERE om.organization_id = $1 AND om.user_id = ANY($2) \
         FOR SHARE OF om, u",
    )
    .bind(organization_id)
    .bind(user_ids)
    .fetch_all(&mut *conn)
    .await
    .map_err(|error| internal("list eligible organization members", &error))?;
    // Every eligible row names a requested id (the `ANY` predicate), and
    // `organization_members` is keyed on `(user_id, organization_id)` so
    // each user appears at most once: matching counts mean matching sets.
    if rows.len() != requested.len() {
        return Err(validation(
            "users",
            "every id must name a live member of the group's organization",
        ));
    }
    Ok(())
}

/// Reject ids that are not live users.
///
/// This is the global existence gate. Group membership additionally runs
/// [`require_organization_member_ids`] inside the write transaction; this
/// check keeps its unchanged pre-transaction answer (and its duplicate-id
/// rejection, since duplicate ids can never match a live-row count) for
/// every lane that shares it.
pub(crate) async fn require_live_users(pool: &PgPool, user_ids: &[Uuid]) -> Result<(), ApiError> {
    if user_ids.is_empty() {
        return Ok(());
    }
    let row = sqlx::query(
        "SELECT count(*) AS total FROM users WHERE id = ANY($1) AND deleted_at IS NULL",
    )
    .bind(user_ids)
    .fetch_one(pool)
    .await
    .map_err(|error| internal("count live users", &error))?;
    let live: i64 = row.get("total");
    if usize::try_from(live).unwrap_or_default() != user_ids.len() {
        return Err(validation("users", "every id must name a live user"));
    }
    Ok(())
}

/// Replace the group membership; returns `(added, removed)` ids. The
/// removal side deliberately drops every stored row the intended set omits,
/// including legacy cross-organization rows: eligibility is validated by
/// the caller (see [`lock_group_organization`] and
/// [`require_organization_member_ids`]) before this runs.
pub(crate) async fn replace_group_members(
    conn: &mut PgConnection,
    group_id: Uuid,
    users: &[Uuid],
) -> Result<(Vec<Uuid>, Vec<Uuid>), ApiError> {
    let before = sqlx::query("SELECT user_id FROM group_members WHERE group_id = $1")
        .bind(group_id)
        .fetch_all(&mut *conn)
        .await
        .map_err(|error| internal("load group members", &error))?;
    let before: Vec<Uuid> = before.into_iter().map(|row| row.get("user_id")).collect();
    sqlx::query("DELETE FROM group_members WHERE group_id = $1 AND NOT (user_id = ANY($2))")
        .bind(group_id)
        .bind(users)
        .execute(&mut *conn)
        .await
        .map_err(|error| internal("remove group members", &error))?;
    let inserted = sqlx::query(
        "INSERT INTO group_members (group_id, user_id) \
         SELECT $1, u.id FROM unnest($2::uuid[]) AS u(id) \
         WHERE NOT EXISTS (SELECT 1 FROM group_members gm \
                           WHERE gm.group_id = $1 AND gm.user_id = u.id) \
         RETURNING user_id",
    )
    .bind(group_id)
    .bind(users)
    .fetch_all(&mut *conn)
    .await
    .map_err(|error| internal("add group members", &error))?;
    let added: Vec<Uuid> = inserted.into_iter().map(|row| row.get("user_id")).collect();
    let removed: Vec<Uuid> = before
        .into_iter()
        .filter(|id| !users.contains(id))
        .collect();
    Ok((added, removed))
}

fn org_from_row(row: sqlx::postgres::PgRow) -> OrganizationResponse {
    OrganizationResponse {
        id: row.get("id"),
        name: row.get("name"),
        display_name: row.get("display_name"),
        description: row.get("description"),
        icon: row.get("icon"),
        is_default: row.get("is_default"),
        default_member_roles: row.get("default_member_roles"),
        created_at: row.get("created_at"),
        updated_at: row.get("updated_at"),
    }
}
