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
//! - `organizations.default_member_roles` names org-scope roles that every
//!   member of that organization holds on top of their explicit
//!   `role_assignments`. They resolve exactly like explicit in-org
//!   assignments — same scope rules, same level ladder (so explicit denies
//!   and higher-level votes keep precedence), and same token-scope
//!   intersection — but only while the membership row lives, only against
//!   live role rows of that same organization, and never site-level
//!   grants (org-scope roles carry no site context). A changed default set
//!   must go through [`invalidate_role_cache`]; the `organizations` table
//!   carries no role-cache epoch trigger (see the lane report).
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
        model::{Action, Actor, Effect, Grant, Level, Resource, resources},
    },
};

/// Cached-role TTL backstop (spec 03: global epoch plus a 60s TTL).
pub const ROLE_CACHE_TTL: Duration = Duration::from_secs(60);

/// Bound on distinct cached principals; insert purges stale/foreign entries.
const ROLE_CACHE_CAPACITY: usize = 4096;

static ROLE_EPOCH: AtomicU64 = AtomicU64::new(1);

/// The deployment-wide epoch adopted from `coordination_state('role_cache')`
/// (migration 0039): bumped by database triggers on every grant-affecting
/// write, delivered through the HA listener
/// ([`crate::ha::cache_sync`]). `0` until a shared epoch is observed, which
/// is the single-replica (pre-0039) posture. An entry is only fresh while
/// its epoch equals [`effective_epoch`], so a write on ANY replica
/// invalidates EVERY replica's cache within one notify hop.
static ROLE_SHARED_EPOCH: AtomicU64 = AtomicU64::new(0);

/// The epoch cached entries must match: the stronger of the local bump
/// counter and the shared database epoch.
fn effective_epoch() -> u64 {
    ROLE_EPOCH
        .load(Ordering::SeqCst)
        .max(ROLE_SHARED_EPOCH.load(Ordering::SeqCst))
}

/// Adopt the shared role-cache epoch from the database (see
/// [`crate::ha::cache_sync`]). Monotonic: an older notification never
/// revives anything. A newer epoch clears the cache immediately - the
/// conservative direction, one extra fetch per principal per rotation.
pub fn adopt_shared_role_epoch(epoch: u64) {
    if ROLE_SHARED_EPOCH.fetch_max(epoch, Ordering::SeqCst) < epoch {
        if let Ok(mut guard) = cache().lock() {
            guard.clear();
        }
    }
}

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
/// `organization_members`, `group_members`, or an organization's
/// `default_member_roles` (role/assignment writers must treat it as part of
/// the mutation, not an optimization).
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
        let epoch = effective_epoch();
        if let Ok(guard) = cache().lock()
            && let Some(hit) = guard.get(&key)
            && hit.epoch == epoch
            && hit.fetched_at.elapsed() < ROLE_CACHE_TTL
        {
            return Ok(hit.resolved.clone());
        }
        let mut resolved = match &self.db {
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
        // The self-service floor rides every resolution (cached or not):
        // the personal verbs are owner-only by engine semantics, not by
        // seeded role grants, so ordinary members never need an admin
        // grant to read or update their OWN personal resources.
        resolved.grants.extend(personal_self_service_floor());
        if let Ok(mut guard) = cache().lock() {
            if guard.len() >= ROLE_CACHE_CAPACITY {
                guard.retain(|_, entry| {
                    entry.epoch == effective_epoch() && entry.fetched_at.elapsed() < ROLE_CACHE_TTL
                });
            }
            // A concurrent invalidate_role_cache() (or shared-epoch adoption)
            // during the fetch must not be undone by this (older) insert.
            if effective_epoch() == epoch {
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

/// Resource types whose rows users own personally: the self-service
/// personal verbs (`read_personal` / `update_personal`, see
/// [`super::model::Action`]) are engine-evaluated against these with the
/// concrete row attached as the owner. The Git SSH keypair hangs off the
/// user row; notification preferences and web-push subscriptions are
/// per-user rows of their own.
pub(crate) const PERSONAL_SELF_SERVICE_RESOURCES: &[&str] = &[
    resources::USER,
    "notification_preference",
    "webpush_subscription",
];

/// The self-service floor: User-level Allows for the personal verbs on
/// [`PERSONAL_SELF_SERVICE_RESOURCES`].
///
/// Engine semantics keep this narrow by construction: `Level::User` grants
/// fire only when the resource names the actor as its owner, so the floor
/// never reaches another user's row; the personal verbs are distinct
/// actions, so it cannot widen an ordinary `read`/`update`/`delete` admin
/// check; the level ladder keeps any explicit Site/Org/OrgMember deny (and
/// an explicit User-level deny on the same pair) above it; and the engine
/// still intersects every allow with the credential's token scope (an
/// empty or unrelated PAT scope denies, a `read`-only PAT never reaches a
/// `update_personal` check, and a resource-allow-listed credential is
/// pinned exactly as elsewhere). It deliberately grants nothing about
/// OTHER users' resources or deployment administration — foreign targets
/// keep their ordinary resource RBAC, and site verbs are untouched.
pub(crate) fn personal_self_service_floor() -> Vec<Grant> {
    PERSONAL_SELF_SERVICE_RESOURCES
        .iter()
        .copied()
        .flat_map(|resource_type| {
            [
                Grant::allow(
                    Level::User,
                    resource_type,
                    Action::ReadPersonal.as_str(),
                    None,
                ),
                Grant::allow(
                    Level::User,
                    resource_type,
                    Action::UpdatePersonal.as_str(),
                    None,
                ),
            ]
        })
        .collect()
}

/// The coder-agents vertical's resource types (plan §3.1). The lane's
/// owner floor covers these; every probe, ACL surface, and PAT mapping for
/// the vertical keys off the same list.
pub(crate) const CODER_AGENTS_RESOURCES: &[&str] = &[
    resources::CODER_CHAT,
    resources::CODER_ATTACHMENT,
    resources::AI_PROVIDER,
    resources::MCP_SERVER,
    resources::CODER_SKILL,
];

/// The coder-agents owner floor: User-level wildcards over
/// [`CODER_AGENTS_RESOURCES`], mirroring the built-in workspace-owner floor
/// (`workspaces::resolve_workspace_actor`) rather than seeding role rows.
///
/// Engine semantics keep it narrow by construction: User-level grants fire
/// only when the resource names the actor as its OWNER, so the floor never
/// reaches a peer's row, an ACL-shared row, or an unowned type-set question
/// (create answers through organization roles, not the floor). Explicit
/// Site/Org/OrgMember denies — and a User-level deny on the same pair —
/// outrank it through the normal level ladder. The attached credential
/// scope still intersects every allow: a `read`-only PAT never reaches a
/// `run` or `read_secret` check, and a resource-allow-listed credential
/// stays pinned to its listed ids at [`Resource::scope_address`], so
/// create-time questions against new UUIDs fail closed exactly like the
/// create-file safeguard. Unlike [`personal_self_service_floor`] this is
/// NOT attached to every resolution: only the coder-agents lane resolver
/// (`crate::coder_agents::rbac::resolve_coder_agents_actor`) adds it, so
/// other surfaces and the role-seeded `authorization/check` posture are
/// untouched.
pub(crate) fn coder_agents_owner_floor() -> Vec<Grant> {
    CODER_AGENTS_RESOURCES
        .iter()
        .copied()
        .map(|resource_type| Grant::allow(Level::User, resource_type, "*", None))
        .collect()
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

    let explicit_rows = sqlx::query(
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

    // Organization default member roles (`organizations.default_member_roles`)
    // fold into every member's grant set exactly like explicit in-org
    // assignments: the join anchors on the actor's membership rows, matches
    // each name case-insensitively against LIVE roles of that same
    // organization (unknown, soft-deleted, or cross-org names join nothing),
    // and inherits every scope rule downstream. No `role_assignments` row is
    // materialized — removing the membership or clearing the configuration is
    // sufficient to revoke.
    let default_rows = sqlx::query(
        "SELECT r.organization_id AS role_organization,
                om.organization_id AS assignment_organization,
                rg.level, rg.effect, rg.resource_type, rg.action
         FROM organization_members om
         JOIN organizations o ON o.id = om.organization_id AND o.deleted_at IS NULL
         CROSS JOIN LATERAL unnest(o.default_member_roles) AS d(name)
         JOIN roles r ON r.organization_id = om.organization_id
                      AND lower(btrim(d.name)) = lower(r.name)
                      AND r.deleted_at IS NULL
         LEFT JOIN role_grants rg ON rg.role_id = r.id
         WHERE om.user_id = $1",
    )
    .bind(user_id)
    .fetch_all(db)
    .await
    .map_err(|error| ResolveError(error.to_string()))?;

    let mut grants = Vec::new();
    collect_grants(&explicit_rows, false, &memberships, &mut grants)?;
    collect_grants(&default_rows, true, &memberships, &mut grants)?;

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

/// Turn assignment-join rows (both queries above share the column shape)
/// into scoped grants, following the module's scope conventions.
/// `from_defaults` marks rows synthesized from an organization's default
/// role configuration: org-scope roles carry no site context, so a
/// `site`-level grant on a default-role row is dropped rather than voted
/// (a defaults write must never inject site-wide power). Equal grants are
/// collapsed so a role that is both explicitly assigned and a default
/// costs one cache entry; the evaluator is idempotent either way.
fn collect_grants(
    rows: &[sqlx::postgres::PgRow],
    from_defaults: bool,
    memberships: &[Uuid],
    grants: &mut Vec<Grant>,
) -> Result<(), ResolveError> {
    for row in rows {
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
        if from_defaults && level == Level::Site {
            continue;
        }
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
        let grant = Grant {
            level,
            effect,
            resource_type,
            action,
            org: grant_org,
        };
        if !grants.contains(&grant) {
            grants.push(grant);
        }
    }
    Ok(())
}
