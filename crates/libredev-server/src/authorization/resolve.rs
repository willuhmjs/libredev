//! Actor and grant resolution against `roles` / `role_assignments` /
//! `role_grants` (the real `0001_baseline_core` tables), with a process-wide
//! cache and explicit invalidation (spec 03 "Expansion": no background jobs).
//!
//! Scope conventions distilled from the DDL (and already relied upon by
//! `audit::api::database_access`):
//!
//! - `roles.organization_id IS NULL` means a site-scope role. Its `site`,
//!   `user`, and `org_member` grants are loaded scope-free; its `org` grants
//!   are ignored (a site role carries no organization context).
//! - An org-scope role's assignments only count when the
//!   `role_assignments.organization_id` equals the role's own organization.
//!   Its `org`/`org_member`/`user` grants are loaded scoped to that
//!   organization; its `site` grants are ignored.
//! - `org`- and `org_member`-level grants are loaded only for organizations
//!   the actor holds an `organization_members` row in (known-org asymmetry).
//!   The engine re-checks membership so a stale cache or hand-built grant
//!   list cannot bypass it.
//! - The coarse authn `Role::Owner` bit injects a site-scope wildcard allow,
//!   mirroring today's deployment-owner checks.
//!
//! `role_assignments.organization_id` is `NOT NULL`, so site-scope
//! assignments carry a sentinel organization id (the zero UUID, matching the
//! `roles_scope_name_active` index convention). The evaluator ignores that
//! column for site-scope roles; see the DDL-vs-spec flags in the lane report.

use std::{
    collections::HashMap,
    sync::{
        OnceLock,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use sqlx::{PgPool, Row as _};
use uuid::Uuid;

use crate::{
    ApiError, AppState,
    authorization::{
        engine::{Decision, evaluate},
        model::{Action, Actor, Effect, Grant, Level, Resource},
    },
};

/// Cached-role TTL backstop (spec 03: global epoch plus a 60s TTL).
pub const ROLE_CACHE_TTL: Duration = Duration::from_secs(60);

/// Bound on distinct cached principals; insert purges stale/foreign entries.
const ROLE_CACHE_CAPACITY: usize = 4096;

static ROLE_EPOCH: AtomicU64 = AtomicU64::new(1);

#[derive(Clone)]
struct CachedPrincipal {
    epoch: u64,
    fetched_at: Instant,
    resolved: ResolvedActor,
}

static ROLE_CACHE: OnceLock<std::sync::Mutex<HashMap<(Uuid, bool), CachedPrincipal>>> =
    OnceLock::new();

fn cache() -> &'static std::sync::Mutex<HashMap<(Uuid, bool), CachedPrincipal>> {
    ROLE_CACHE.get_or_init(|| std::sync::Mutex::new(HashMap::new()))
}

/// Drop every cached principal and bump the epoch so in-flight lookups
/// started before this call never overwrite fresher entries. Call this after
/// any write to `roles`, `role_assignments`, `role_grants`,
/// `organization_members`, or `group_members` (role/assignment writers must
/// treat it as part of the mutation, not an optimization).
pub fn invalidate_role_cache() {
    ROLE_EPOCH.fetch_add(1, Ordering::SeqCst);
    if let Ok(mut guard) = cache().lock() {
        guard.clear();
    }
}

/// A user plus the fully-scoped grants they hold.
#[derive(Clone, Debug)]
pub struct ResolvedActor {
    pub actor: Actor,
    pub grants: Vec<Grant>,
}

/// Failures resolving grants (database availability only; an unresolved
/// actor never means "allow").
#[derive(Debug, thiserror::Error)]
#[error("authorization lookup failed: {0}")]
pub struct ResolveError(String);

impl ResolveError {
    /// The canonical internal envelope for a lookup failure.
    #[must_use]
    pub fn into_api_error(self) -> ApiError {
        ApiError::from(
            libredev_common::Error::internal("Authorization is unavailable.").with_detail(self.0),
        )
    }
}

/// The compiled authorization engine: grant resolution plus evaluation for
/// one deployment. Cheap to clone; the pool and caches are shared.
#[derive(Clone)]
pub struct Authz {
    db: Option<PgPool>,
}

impl Authz {
    /// Resolve from Postgres.
    #[must_use]
    pub fn new(db: PgPool) -> Self {
        Self { db: Some(db) }
    }

    /// No database attached: only the deployment-owner fallback exists, so
    /// every other principal denies. Mirrors `audit::api::resolve_access`.
    #[must_use]
    pub fn unwired() -> Self {
        Self { db: None }
    }

    /// Build from server state (routes and extractors use this; the lane
    /// does not add an `AppState` field).
    #[must_use]
    pub fn from_state(state: &AppState) -> Self {
        state.db.clone().map_or_else(Self::unwired, Self::new)
    }

    /// Invalidate every cached principal (see [`invalidate_role_cache`]).
    pub fn invalidate(&self) {
        invalidate_role_cache();
    }

    /// Resolve the actor and their grants, consulting the process cache.
    ///
    /// # Errors
    ///
    /// Returns [`ResolveError`] on database failure. Never fails closed to
    /// "allow": callers convert errors to 500s, denials to 403s.
    pub async fn resolve_user(
        &self,
        user_id: Uuid,
        deployment_owner: bool,
    ) -> Result<ResolvedActor, ResolveError> {
        let key = (user_id, deployment_owner);
        let epoch = ROLE_EPOCH.load(Ordering::SeqCst);
        if let Ok(guard) = cache().lock()
            && let Some(hit) = guard.get(&key)
            && hit.epoch == epoch
            && hit.fetched_at.elapsed() < ROLE_CACHE_TTL
        {
            return Ok(hit.resolved.clone());
        }
        let resolved = match &self.db {
            Some(db) => fetch_principal(db, user_id, deployment_owner).await?,
            None => ResolvedActor {
                actor: Actor {
                    deployment_owner,
                    ..Actor::user(user_id)
                },
                // The fallback is the deployment owner's, not a blanket
                // site grant: without a database every other principal
                // resolves to no grants and denies.
                grants: if deployment_owner {
                    deployment_owner_grants()
                } else {
                    Vec::new()
                },
            },
        };
        if let Ok(mut guard) = cache().lock() {
            if guard.len() >= ROLE_CACHE_CAPACITY {
                guard.retain(|_, entry| {
                    entry.epoch == ROLE_EPOCH.load(Ordering::SeqCst)
                        && entry.fetched_at.elapsed() < ROLE_CACHE_TTL
                });
            }
            // A concurrent invalidate_role_cache() during the fetch must not
            // be undone by this (older) insert.
            if ROLE_EPOCH.load(Ordering::SeqCst) == epoch {
                guard.insert(
                    key,
                    CachedPrincipal {
                        epoch,
                        fetched_at: Instant::now(),
                        resolved: resolved.clone(),
                    },
                );
            }
        }
        Ok(resolved)
    }

    /// Resolve and evaluate in one step (the handler-side funnel).
    ///
    /// # Errors
    ///
    /// Returns [`ResolveError`] on database failure.
    pub async fn check_user(
        &self,
        user_id: Uuid,
        deployment_owner: bool,
        action: Action,
        resource: &Resource,
    ) -> Result<Decision, ResolveError> {
        let resolved = self.resolve_user(user_id, deployment_owner).await?;
        Ok(evaluate(
            &resolved.actor,
            &resolved.grants,
            action,
            resource,
        ))
    }
}

fn deployment_owner_grants() -> Vec<Grant> {
    vec![Grant::allow(Level::Site, "*", "*", None)]
}

/// One query batch per spec 03 "Expansion": assignments joined to roles
/// joined to grants, plus membership and group rows.
async fn fetch_principal(
    db: &PgPool,
    user_id: Uuid,
    deployment_owner: bool,
) -> Result<ResolvedActor, ResolveError> {
    let membership_rows =
        sqlx::query("SELECT organization_id FROM organization_members WHERE user_id = $1")
            .bind(user_id)
            .fetch_all(db)
            .await
            .map_err(|error| ResolveError(error.to_string()))?;
    let memberships = membership_rows
        .iter()
        .map(|row| row.try_get::<Uuid, _>("organization_id"))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| ResolveError(error.to_string()))?;

    let group_rows = sqlx::query(
        "SELECT gm.group_id
         FROM group_members gm
         JOIN groups g ON g.id = gm.group_id
         WHERE gm.user_id = $1 AND g.deleted_at IS NULL",
    )
    .bind(user_id)
    .fetch_all(db)
    .await
    .map_err(|error| ResolveError(error.to_string()))?;
    let groups = group_rows
        .iter()
        .map(|row| row.try_get::<Uuid, _>("group_id"))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| ResolveError(error.to_string()))?;

    let rows = sqlx::query(
        "SELECT r.organization_id AS role_organization,
                ra.organization_id AS assignment_organization,
                rg.level, rg.effect, rg.resource_type, rg.action
         FROM role_assignments ra
         JOIN roles r ON r.id = ra.role_id AND r.deleted_at IS NULL
         LEFT JOIN role_grants rg ON rg.role_id = r.id
         WHERE ra.user_id = $1",
    )
    .bind(user_id)
    .fetch_all(db)
    .await
    .map_err(|error| ResolveError(error.to_string()))?;

    let mut grants = Vec::new();
    for row in &rows {
        let role_organization = row
            .try_get::<Option<Uuid>, _>("role_organization")
            .map_err(|error| ResolveError(error.to_string()))?;
        let assignment_organization = row
            .try_get::<Uuid, _>("assignment_organization")
            .map_err(|error| ResolveError(error.to_string()))?;
        let level: Option<String> = row
            .try_get("level")
            .map_err(|error| ResolveError(error.to_string()))?;
        let effect: Option<String> = row
            .try_get("effect")
            .map_err(|error| ResolveError(error.to_string()))?;
        let resource_type: Option<String> = row
            .try_get("resource_type")
            .map_err(|error| ResolveError(error.to_string()))?;
        let action: Option<String> = row
            .try_get("action")
            .map_err(|error| ResolveError(error.to_string()))?;
        let (Some(level), Some(effect), Some(resource_type), Some(action)) =
            (level, effect, resource_type, action)
        else {
            // Role without grants (or assignment with no grant rows yet).
            continue;
        };
        let Ok(level) = level.parse::<Level>() else {
            continue;
        };
        let Ok(effect) = effect.parse::<Effect>() else {
            continue;
        };
        let grant_org = match role_organization {
            // Site-scope role: org-level rows carry no scope and are dropped.
            None if level == Level::Org => continue,
            None => None,
            Some(organization) => {
                // Org-scope role: the assignment must name the role's own org,
                // and grants fire inside it.
                if assignment_organization != organization {
                    continue;
                }
                if matches!(level, Level::Org | Level::OrgMember)
                    && !memberships.contains(&organization)
                {
                    continue;
                }
                Some(organization)
            }
        };
        grants.push(Grant {
            level,
            effect,
            resource_type,
            action,
            org: grant_org,
        });
    }

    if deployment_owner {
        grants.extend(deployment_owner_grants());
    }

    Ok(ResolvedActor {
        actor: Actor {
            groups,
            memberships,
            deployment_owner,
            ..Actor::user(user_id)
        },
        grants,
    })
}
