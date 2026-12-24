//! Postgres persistence for organization custom roles and their assignments.
//!
//! The baseline `roles` / `role_grants` / `role_assignments` tables are the
//! authority; no parallel custom-role table is introduced. Every read and
//! write in this module is qualified by the organization (or by the site
//! scope for the existing site-role assignment hardening).

use sqlx::{PgConnection, PgPool, Row as _};
use uuid::Uuid;

use crate::ApiError;

use super::super::{internal, not_found, unique_conflict, validation};
use super::model::{RoleGrant, RoleScope, StoredRole};

/// Load every live role in one organization, including system roles. System
/// roles are readable so their permissions and assignment state are visible;
/// mutation handlers separately refuse to change them.
pub(crate) async fn list(
    pool: &PgPool,
    organization_id: Uuid,
) -> Result<Vec<StoredRole>, ApiError> {
    let rows = sqlx::query(concat!(
        "SELECT r.id, r.name, r.display_name, r.organization_id, r.is_system, rg.level, rg.effect, rg.resource_type, rg.action", " FROM roles r \
         LEFT JOIN role_grants rg ON rg.role_id = r.id \
         WHERE r.organization_id = $1 AND r.deleted_at IS NULL \
         ORDER BY r.is_system DESC, r.name, rg.level, rg.resource_type, rg.action"
    ))
    .bind(organization_id)
    .fetch_all(pool)
    .await
    .map_err(|error| internal("list organization roles", &error))?;
    Ok(rows_from_rows(rows))
}

/// Fetch one live role by UUID or case-insensitive name inside exactly one
/// organization. A role id from another organization therefore cannot be
/// used to read or mutate it through this route.
pub(crate) async fn fetch(
    pool: &PgPool,
    organization_id: Uuid,
    raw_role: &str,
) -> Result<StoredRole, ApiError> {
    let role_id = Uuid::parse_str(raw_role).ok();
    let rows = if let Some(role_id) = role_id {
        sqlx::query(concat!(
            "SELECT r.id, r.name, r.display_name, r.organization_id, r.is_system, rg.level, rg.effect, rg.resource_type, rg.action", " FROM roles r \
             LEFT JOIN role_grants rg ON rg.role_id = r.id \
             WHERE r.organization_id = $1 AND r.id = $2 AND r.deleted_at IS NULL \
             ORDER BY rg.level, rg.resource_type, rg.action"
        ))
        .bind(organization_id)
        .bind(role_id)
        .fetch_all(pool)
        .await
    } else {
        sqlx::query(concat!(
            "SELECT r.id, r.name, r.display_name, r.organization_id, r.is_system, rg.level, rg.effect, rg.resource_type, rg.action", " FROM roles r \
             LEFT JOIN role_grants rg ON rg.role_id = r.id \
             WHERE r.organization_id = $1 AND lower(r.name) = lower($2) \
               AND r.deleted_at IS NULL \
             ORDER BY rg.level, rg.resource_type, rg.action"
        ))
        .bind(organization_id)
        .bind(raw_role)
        .fetch_all(pool)
        .await
    }
    .map_err(|error| internal("fetch organization role", &error))?;
    rows_from_rows(rows)
        .into_iter()
        .next()
        .ok_or_else(not_found)
}

/// Load selected roles for assignment checks. The scope predicate is part of
/// the query, not a post-filter, so a site role can never be smuggled into an
/// organization assignment (or vice versa).
pub(crate) async fn roles_by_ids(
    pool: &PgPool,
    scope: RoleScope,
    role_ids: &[Uuid],
) -> Result<Vec<StoredRole>, ApiError> {
    if role_ids.is_empty() {
        return Ok(Vec::new());
    }
    let (sql, organization_id) = match scope {
        RoleScope::Organization(organization_id) => (
            concat!(
                "SELECT r.id, r.name, r.display_name, r.organization_id, r.is_system, rg.level, rg.effect, rg.resource_type, rg.action",
                " FROM roles r \
                 LEFT JOIN role_grants rg ON rg.role_id = r.id \
                 WHERE r.organization_id = $1 AND r.id = ANY($2) AND r.deleted_at IS NULL \
                 ORDER BY r.id, rg.level, rg.resource_type, rg.action"
            ),
            Some(organization_id),
        ),
        RoleScope::Site => (
            concat!(
                "SELECT r.id, r.name, r.display_name, r.organization_id, r.is_system, rg.level, rg.effect, rg.resource_type, rg.action",
                " FROM roles r \
                 LEFT JOIN role_grants rg ON rg.role_id = r.id \
                 WHERE r.organization_id IS NULL AND r.id = ANY($1) AND r.deleted_at IS NULL \
                 ORDER BY r.id, rg.level, rg.resource_type, rg.action"
            ),
            None,
        ),
    };
    let mut query = sqlx::query(sql);
    if let Some(organization_id) = organization_id {
        query = query.bind(organization_id).bind(role_ids);
    } else {
        query = query.bind(role_ids);
    }
    let rows = query
        .fetch_all(pool)
        .await
        .map_err(|error| internal("load roles for assignment", &error))?;
    let roles = rows_from_rows(rows);
    if roles.len() != role_ids.len() {
        return Err(validation(
            "roles",
            "every role must belong to the requested scope",
        ));
    }
    Ok(roles)
}

/// Transactional counterpart used by assignment writers to re-read and lock
/// role rows before changing assignments. `FOR UPDATE OF r` serializes with
/// this module's role updates, which also lock the role row.
pub(crate) async fn roles_by_ids_tx(
    conn: &mut PgConnection,
    scope: RoleScope,
    role_ids: &[Uuid],
) -> Result<Vec<StoredRole>, ApiError> {
    if role_ids.is_empty() {
        return Ok(Vec::new());
    }
    let (sql, organization_id) = match scope {
        RoleScope::Organization(organization_id) => (
            concat!(
                "SELECT r.id, r.name, r.display_name, r.organization_id, r.is_system, rg.level, rg.effect, rg.resource_type, rg.action",
                " FROM roles r \
                 LEFT JOIN role_grants rg ON rg.role_id = r.id \
                 WHERE r.organization_id = $1 AND r.id = ANY($2) AND r.deleted_at IS NULL \
                 ORDER BY r.id, rg.level, rg.resource_type, rg.action \
                 FOR UPDATE OF r"
            ),
            Some(organization_id),
        ),
        RoleScope::Site => (
            concat!(
                "SELECT r.id, r.name, r.display_name, r.organization_id, r.is_system, rg.level, rg.effect, rg.resource_type, rg.action",
                " FROM roles r \
                 LEFT JOIN role_grants rg ON rg.role_id = r.id \
                 WHERE r.organization_id IS NULL AND r.id = ANY($1) AND r.deleted_at IS NULL \
                 ORDER BY r.id, rg.level, rg.resource_type, rg.action \
                 FOR UPDATE OF r"
            ),
            None,
        ),
    };
    let mut query = sqlx::query(sql);
    if let Some(organization_id) = organization_id {
        query = query.bind(organization_id).bind(role_ids);
    } else {
        query = query.bind(role_ids);
    }
    let rows = query
        .fetch_all(&mut *conn)
        .await
        .map_err(|error| internal("lock roles for assignment", &error))?;
    let roles = rows_from_rows(rows);
    if roles.len() != role_ids.len() {
        return Err(validation(
            "roles",
            "every role must belong to the requested scope",
        ));
    }
    Ok(roles)
}

/// Whether a live role with this name exists in the organization or at site
/// scope. The latter prevents a custom role from shadowing a built-in site
/// role even though the database's per-scope unique index would permit it.
pub(crate) async fn name_taken(
    pool: &PgPool,
    organization_id: Uuid,
    name: &str,
) -> Result<bool, ApiError> {
    let row = sqlx::query(
        "SELECT EXISTS (SELECT 1 FROM roles \
         WHERE deleted_at IS NULL AND lower(name) = lower($1) \
           AND (organization_id = $2 OR organization_id IS NULL)) AS taken",
    )
    .bind(name)
    .bind(organization_id)
    .fetch_one(pool)
    .await
    .map_err(|error| internal("role name uniqueness", &error))?;
    Ok(row.get("taken"))
}

/// Insert a non-system organization role and all of its organization grants
/// on the caller's transaction.
pub(crate) async fn insert(
    conn: &mut PgConnection,
    organization_id: Uuid,
    name: &str,
    display_name: &str,
    grants: &[RoleGrant],
) -> Result<Uuid, ApiError> {
    let row = sqlx::query(
        "INSERT INTO roles (organization_id, name, display_name, is_system) \
         VALUES ($1, $2, $3, false) RETURNING id",
    )
    .bind(organization_id)
    .bind(name)
    .bind(display_name)
    .fetch_one(&mut *conn)
    .await
    .map_err(|error| {
        unique_conflict(&error, "role name in this organization")
            .unwrap_or_else(|| internal("insert custom role", &error))
    })?;
    let role_id: Uuid = row.get("id");
    insert_grants(conn, role_id, grants).await?;
    Ok(role_id)
}

/// Replace display name and grants for a non-system role. The role row is
/// locked by the caller when assignment authority depends on its grants.
pub(crate) async fn update(
    conn: &mut PgConnection,
    organization_id: Uuid,
    role_id: Uuid,
    display_name: &str,
    grants: &[RoleGrant],
) -> Result<(), ApiError> {
    let updated = sqlx::query(
        "UPDATE roles SET display_name = $3, updated_at = now() \
         WHERE id = $1 AND organization_id = $2 AND is_system = false AND deleted_at IS NULL",
    )
    .bind(role_id)
    .bind(organization_id)
    .bind(display_name)
    .execute(&mut *conn)
    .await
    .map_err(|error| internal("update custom role", &error))?
    .rows_affected();
    if updated == 0 {
        return Err(not_found());
    }
    sqlx::query("DELETE FROM role_grants WHERE role_id = $1")
        .bind(role_id)
        .execute(&mut *conn)
        .await
        .map_err(|error| internal("replace custom role grants", &error))?;
    insert_grants(conn, role_id, grants).await
}

/// Soft-delete a non-system role and remove its grants and all of its
/// assignments in the same transaction. The organization predicate prevents
/// cross-organization cleanup through a borrowed role id.
pub(crate) async fn delete(
    conn: &mut PgConnection,
    organization_id: Uuid,
    role_id: Uuid,
) -> Result<(), ApiError> {
    let deleted = sqlx::query(
        "UPDATE roles SET deleted_at = now(), updated_at = now() \
         WHERE id = $1 AND organization_id = $2 AND is_system = false AND deleted_at IS NULL",
    )
    .bind(role_id)
    .bind(organization_id)
    .execute(&mut *conn)
    .await
    .map_err(|error| internal("delete custom role", &error))?
    .rows_affected();
    if deleted == 0 {
        return Err(not_found());
    }
    sqlx::query("DELETE FROM role_assignments WHERE role_id = $1 AND organization_id = $2")
        .bind(role_id)
        .bind(organization_id)
        .execute(&mut *conn)
        .await
        .map_err(|error| internal("remove custom role assignments", &error))?;
    sqlx::query("DELETE FROM role_grants WHERE role_id = $1")
        .bind(role_id)
        .execute(&mut *conn)
        .await
        .map_err(|error| internal("remove custom role grants", &error))?;
    Ok(())
}

async fn insert_grants(
    conn: &mut PgConnection,
    role_id: Uuid,
    grants: &[RoleGrant],
) -> Result<(), ApiError> {
    for grant in grants {
        sqlx::query(
            "INSERT INTO role_grants (role_id, level, effect, resource_type, action) \
             VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(role_id)
        .bind(&grant.level)
        .bind(&grant.effect)
        .bind(&grant.resource_type)
        .bind(&grant.action)
        .execute(&mut *conn)
        .await
        .map_err(|error| internal("insert custom role grant", &error))?;
    }
    Ok(())
}

fn rows_from_rows(rows: Vec<sqlx::postgres::PgRow>) -> Vec<StoredRole> {
    let mut roles: Vec<StoredRole> = Vec::new();
    for row in rows {
        let id: Uuid = row.get("id");
        let grant = row
            .try_get::<String, _>("level")
            .ok()
            .map(|level| RoleGrant {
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
        roles.push(StoredRole {
            id,
            name: row.get("name"),
            display_name: row.get("display_name"),
            organization_id: row.get("organization_id"),
            is_system: row.get("is_system"),
            grants: grant.into_iter().collect(),
        });
    }
    roles
}
