//! Atomic first-user creation for `server` boot and the CLI `create-user`
//! path (spec 02 `/users/first` semantics, spec 03 initial-owner rules).
//!
//! The primitive is deliberately outside the HTTP surface: boot wiring and
//! the CLI call it directly with a hashed password (the authn
//! `PasswordHasher` output), and the lane HANDOFFS hands over the call
//! sites. It creates, in one transaction:
//!
//! 1. the default organization (idempotently, if none is flagged),
//! 2. the site-scope `owner` role with one wildcard site grant
//!    (idempotently),
//! 3. the active user row, its default-organization membership, the
//!    owner-role assignment on the site sentinel, and the status trail,
//!
//! then records a `User` create audit event. The emptiness check shares a
//! transaction-scoped advisory lock with concurrent booters, so exactly
//! one process can win. The SQL here intentionally mirrors `super::store`
//! but speaks `sqlx::Error` directly: bootstrap has no HTTP envelope to
//! map into.
#![allow(dead_code)] // include-shim targets mount this file without the boot call sites

use sqlx::{PgConnection, PgPool, Row};
use thiserror::Error;
use uuid::Uuid;

use crate::audit::store::AuditError;
use crate::audit::{AuditAction, AuditEvent, AuditRecorder, AuditResource, AuditResourceType};

use super::{SITE_ROLE_SENTINEL, user_snapshot};

/// Name of the automatically created default organization (slug).
pub const DEFAULT_ORGANIZATION_NAME: &str = "default";

/// Name of the site-scope owner role this primitive maintains.
pub const OWNER_ROLE_NAME: &str = "owner";

/// Inputs for [`create_first_user`]; the password is already hashed by the
/// caller's `PasswordHasher` (never plaintext here).
#[derive(Debug, Clone)]
pub struct FirstUserParams<'a> {
    /// Login handle.
    pub username: &'a str,
    /// Contact email.
    pub email: &'a str,
    /// PHC password string from `PasswordHasher::hash`.
    pub hashed_password: &'a str,
    /// Full/display name; defaults to the username when `None`.
    pub name: Option<&'a str>,
}

/// Ids produced by a successful bootstrap.
#[derive(Debug, Clone, Copy)]
#[allow(clippy::struct_field_names)] // row ids by design
pub struct FirstUser {
    /// The new `users.id`.
    pub user_id: Uuid,
    /// The default organization the user joined.
    pub organization_id: Uuid,
    /// The site-scope owner role assigned.
    pub role_id: Uuid,
}

/// Why bootstrap refused or failed.
#[derive(Debug, Error)]
pub enum BootstrapError {
    /// Users already exist; first-user creation is a once-per-deployment
    /// operation.
    #[error("deployment is not empty; first-user creation already happened")]
    NotEmpty,
    /// Storage failure carrying the failing transaction step.
    #[error("bootstrap storage failure ({context}): {source}")]
    Store {
        /// Transaction step that failed.
        context: &'static str,
        /// Driver failure.
        source: sqlx::Error,
    },
    /// Audit write failed after the mutation committed.
    #[error("bootstrap audit failure: {0}")]
    Audit(#[source] AuditError),
}

/// Create the first owner. See the module docs for the full effect list.
///
/// # Errors
///
/// [`BootstrapError::NotEmpty`] when any live, non-system user row exists;
/// [`BootstrapError::Store`] on SQL failure; [`BootstrapError::Audit`]
/// when the post-commit audit write fails.
pub async fn create_first_user(
    pool: &PgPool,
    recorder: &AuditRecorder,
    params: FirstUserParams<'_>,
) -> Result<FirstUser, BootstrapError> {
    let mut tx = pool.begin().await.map_err(|source| BootstrapError::Store {
        context: "begin",
        source,
    })?;
    // Serialize concurrent boot processes racing on the same database.
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext('libredev_bootstrap_first_user'))")
        .execute(&mut *tx)
        .await
        .map_err(|source| BootstrapError::Store {
            context: "advisory lock",
            source,
        })?;
    let row = sqlx::query(
        "SELECT count(*) AS total FROM users WHERE deleted_at IS NULL AND NOT is_system",
    )
    .fetch_one(&mut *tx)
    .await
    .map_err(|source| BootstrapError::Store {
        context: "count users",
        source,
    })?;
    let existing: i64 = row
        .try_get("total")
        .map_err(|source| BootstrapError::Store {
            context: "count users",
            source,
        })?;
    if existing > 0 {
        return Err(BootstrapError::NotEmpty);
    }

    let row = sqlx::query(
        "INSERT INTO users (username, email, name, hashed_password, status) \
         VALUES ($1, $2, $3, $4, 'active') RETURNING id",
    )
    .bind(params.username)
    .bind(params.email)
    .bind(params.name.unwrap_or(params.username))
    .bind(params.hashed_password.as_bytes())
    .fetch_one(&mut *tx)
    .await
    .map_err(|source| BootstrapError::Store {
        context: "insert user",
        source,
    })?;
    let user_id: Uuid = row.try_get("id").map_err(|source| BootstrapError::Store {
        context: "insert user",
        source,
    })?;

    let seed = seed_first_owner_tx(&mut tx, user_id).await?;
    tx.commit().await.map_err(|source| BootstrapError::Store {
        context: "commit",
        source,
    })?;

    crate::authorization::invalidate_role_cache();

    recorder
        .record(
            &AuditEvent::background(
                AuditAction::Create,
                AuditResource::new(AuditResourceType::User, user_id.to_string())
                    .with_target(params.username.to_owned()),
            )
            .with_optional_diff(
                None,
                Some(&user_snapshot(
                    params.username,
                    params.email,
                    "active",
                    "password",
                )),
            ),
        )
        .await
        .map_err(BootstrapError::Audit)?;

    Ok(FirstUser {
        user_id,
        organization_id: seed.organization_id,
        role_id: seed.role_id,
    })
}

/// Identity of the seeded default organization and site owner role.
#[derive(Debug)]
pub struct FirstOwnerSeed {
    /// Default organization the first owner joined.
    pub organization_id: Uuid,
    /// Site-scope owner role assigned on the site sentinel.
    pub role_id: Uuid,
}

/// Seed the owner-role context for an already-inserted first user: default
/// organization, site owner role, membership, sentinel assignment, and the
/// status trail. Callers own the transaction; commit (and
/// [`crate::authorization::invalidate_role_cache`]) afterwards. The durable
/// auth store runs this inside its own first-owner insert so the invariant
/// "a created first owner holds the owner role" cannot be skipped.
pub async fn seed_first_owner_tx(
    tx: &mut PgConnection,
    user_id: Uuid,
) -> Result<FirstOwnerSeed, BootstrapError> {
    let organization_id = ensure_default_organization(tx).await?;
    let role_id = ensure_owner_role(tx).await?;
    sqlx::query("INSERT INTO organization_members (organization_id, user_id) VALUES ($1, $2)")
        .bind(organization_id)
        .bind(user_id)
        .execute(&mut *tx)
        .await
        .map_err(|source| BootstrapError::Store {
            context: "default membership",
            source,
        })?;
    sqlx::query(
        "INSERT INTO role_assignments (role_id, user_id, organization_id) \
         VALUES ($1, $2, $3)",
    )
    .bind(role_id)
    .bind(user_id)
    .bind(SITE_ROLE_SENTINEL)
    .execute(&mut *tx)
    .await
    .map_err(|source| BootstrapError::Store {
        context: "owner assignment",
        source,
    })?;
    sqlx::query("INSERT INTO user_status_changes (user_id, new_status) VALUES ($1, 'active')")
        .bind(user_id)
        .execute(&mut *tx)
        .await
        .map_err(|source| BootstrapError::Store {
            context: "status trail",
            source,
        })?;
    Ok(FirstOwnerSeed {
        organization_id,
        role_id,
    })
}

async fn ensure_default_organization(tx: &mut PgConnection) -> Result<Uuid, BootstrapError> {
    let existing =
        sqlx::query("SELECT id FROM organizations WHERE is_default AND deleted_at IS NULL")
            .fetch_optional(&mut *tx)
            .await
            .map_err(|source| BootstrapError::Store {
                context: "find default org",
                source,
            })?;
    if let Some(row) = existing {
        return row.try_get("id").map_err(|source| BootstrapError::Store {
            context: "default org id",
            source,
        });
    }
    let row = sqlx::query(
        "INSERT INTO organizations (name, display_name, is_default) \
         VALUES ($1, 'Default', true) RETURNING id",
    )
    .bind(DEFAULT_ORGANIZATION_NAME)
    .fetch_one(&mut *tx)
    .await
    .map_err(|source| BootstrapError::Store {
        context: "insert default org",
        source,
    })?;
    row.try_get("id").map_err(|source| BootstrapError::Store {
        context: "default org id",
        source,
    })
}

async fn ensure_owner_role(tx: &mut PgConnection) -> Result<Uuid, BootstrapError> {
    let existing = sqlx::query(
        "SELECT id FROM roles WHERE organization_id IS NULL AND lower(name) = $1 \
         AND deleted_at IS NULL",
    )
    .bind(OWNER_ROLE_NAME)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|source| BootstrapError::Store {
        context: "find owner role",
        source,
    })?;
    if let Some(row) = existing {
        return row.try_get("id").map_err(|source| BootstrapError::Store {
            context: "owner role id",
            source,
        });
    }
    let row = sqlx::query(
        "INSERT INTO roles (organization_id, name, display_name, is_system) \
         VALUES (NULL, $1, 'Owner', true) RETURNING id",
    )
    .bind(OWNER_ROLE_NAME)
    .fetch_one(&mut *tx)
    .await
    .map_err(|source| BootstrapError::Store {
        context: "insert owner role",
        source,
    })?;
    let role_id: Uuid = row.try_get("id").map_err(|source| BootstrapError::Store {
        context: "owner role id",
        source,
    })?;
    // The permission authority is `role_grants`; the fresh owner role gets
    // the site-level wildcard, matching what `resolve` injects for the
    // coarse owner bit.
    sqlx::query(
        "INSERT INTO role_grants (role_id, level, effect, resource_type, action) \
         VALUES ($1, 'site', 'allow', '*', '*')",
    )
    .bind(role_id)
    .execute(&mut *tx)
    .await
    .map_err(|source| BootstrapError::Store {
        context: "owner grants",
        source,
    })?;
    Ok(role_id)
}
