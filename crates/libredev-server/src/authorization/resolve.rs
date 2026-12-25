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
        atomic::{AtomicBool, AtomicU64, Ordering},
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

/// Deployment-wide owner-role workspace-execution removal
/// (libredev-config `disable_owner_role_workspace_execution`, the Coder
/// `DisableOwnerRoleWorkspaceAccess` counterpart). A process-wide latch
/// synced from the (immutable-per-process) server configuration by the
/// authentication middleware on every request, so it is truthful after
/// restart and identical across replicas booting from the same config.
static OWNER_ROLE_WORKSPACE_EXECUTION_DISABLED: AtomicBool = AtomicBool::new(false);

/// Publish the deployment's `disable_owner_role_workspace_execution` posture
/// to grant resolution (see [`owner_role_workspace_execution_disabled`]).
/// The configuration value is a per-process constant, so this runs as an
/// idempotent sync from the auth middleware; a genuine flip (tests, or a
/// future runtime toggle) invalidates the role cache because cached grant
/// sets were built under the old posture.
pub fn set_owner_role_workspace_execution_disabled(disabled: bool) {
    if OWNER_ROLE_WORKSPACE_EXECUTION_DISABLED.swap(disabled, Ordering::SeqCst) != disabled {
        invalidate_role_cache();
    }
}

/// Whether the deployment-owner site grant omits `(workspace, connect)`.
#[must_use]
pub fn owner_role_workspace_execution_disabled() -> bool {
    OWNER_ROLE_WORKSPACE_EXECUTION_DISABLED.load(Ordering::SeqCst)
}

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

/// The deployment-owner privilege set: today's coarse `Role::Owner` bit
/// compiled into Site-level grants. Unset deployment posture is the single
/// `*`/`*` wildcard. With `disable_owner_role_workspace_execution` set, the
/// wildcard is expanded per action — every action except `connect` keeps a
/// full resource-type wildcard, so every other owner privilege (including
/// free-form resource types outside [`resources`]) is bit-for-bit
/// wildcard-equivalent, and only `(workspace, connect)` loses its Site-level
/// source. `Action::Connect` is only ever evaluated against workspace
/// resources, so omitting it site-wide removes exactly the foreign-workspace
/// connect reach and nothing else.
///
/// Expansion (not a Site-level deny on the pair) is required by the
/// engine's first-matching-level ladder: a Site deny would fire before the
/// Org/OrgMember/User levels and strip delegated administrators and the
/// workspace-owner floors alike. With the Site level simply not firing for
/// this pair, owner-role users keep connecting to their OWN workspaces
/// through the User-level owner floors (`workspaces::resolve_workspace_actor`,
/// the terminal and dial owner bypasses), and foreign workspaces open only
/// through a real role grant or ACL share.
fn deployment_owner_grants() -> Vec<Grant> {
    if owner_role_workspace_execution_disabled() {
        Action::ALL
            .iter()
            .filter(|action| **action != Action::Connect)
            .map(|action| Grant::allow(Level::Site, "*", action.as_str(), None))
            .collect()
    } else {
        vec![Grant::allow(Level::Site, "*", "*", None)]
    }
}

/// The site-level grants the seeded owner role contributes for one stored
/// grant row while `disable_owner_role_workspace_execution` is set
/// (see the filter in [`collect_grants`]). A wildcard footprint that covers
/// `(workspace, connect)` is re-emitted without that pair - exactly the
/// expansion [`deployment_owner_grants`] applies to the injected wildcard -
/// and every other row passes through unchanged.
fn owner_role_site_grants(resource_type: &str, action: &str) -> Vec<Grant> {
    let type_covers_workspace = matches!(resource_type, "*" | "workspace");
    let action_covers_connect = matches!(action, "*" | "connect");
    if !(type_covers_workspace && action_covers_connect) {
        return vec![Grant::allow(Level::Site, resource_type, action, None)];
    }
    if resource_type == "*" && action == "*" {
        return Action::ALL
            .iter()
            .filter(|action| **action != Action::Connect)
            .map(|action| Grant::allow(Level::Site, "*", action.as_str(), None))
            .collect();
    }
    if resource_type == "*" {
        // ("*", "connect"): pure foreign-connect reach, nothing left over.
        return Vec::new();
    }
    if action == "*" {
        return Action::ALL
            .iter()
            .filter(|action| **action != Action::Connect)
            .map(|action| {
                Grant::allow(Level::Site, resources::WORKSPACE, action.as_str(), None)
            })
            .collect();
    }
    Vec::new()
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
                r.name AS role_name, r.is_system AS role_is_system,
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
                r.name AS role_name, r.is_system AS role_is_system,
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
        // The seeded system owner role carries a site-level `*`/`*` grant
        // that exists solely to mirror the injected `deployment_owner`
        // wildcard (see `users::bootstrap::seed_first_owner_tx`). With
        // `disable_owner_role_workspace_execution` set, that mirror must
        // lose the `(workspace, connect)` pair exactly like the injected
        // wildcard does - otherwise the role row would quietly restore the
        // reach through every funnel that resolves with
        // `deployment_owner = false`. Only the site-scope system role named
        // like the owner role is rewritten, and only its wildcard footprints
        // that cover the pair: every other grant from any role (including
        // an organization's own custom role that happens to be named
        // "owner") passes through untouched, so delegated grants and
        // explicit denies keep their normal posture.
        if owner_role_workspace_execution_disabled()
            && level == Level::Site
            && effect == Effect::Allow
            && role_organization.is_none()
            && row.try_get::<Option<bool>, _>("role_is_system")
                .map_err(|error| ResolveError(error.to_string()))?
                == Some(true)
            && row.try_get::<Option<String>, _>("role_name")
                .map_err(|error| ResolveError(error.to_string()))?
                .is_some_and(|name| {
                    name.trim().eq_ignore_ascii_case(crate::users::bootstrap::OWNER_ROLE_NAME)
                })
        {
            let expanded = owner_role_site_grants(&resource_type, &action);
            for grant in expanded {
                if !grants.contains(&grant) {
                    grants.push(grant);
                }
            }
            continue;
        }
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::authorization::engine::evaluate;

    /// The owner-role latch is process-global; every test here takes this
    /// lock, sets its posture, and restores the previous posture on exit so
    /// concurrent tests (and later tests in the binary) never observe a
    /// half-toggled flag.
    static LATCH: std::sync::Mutex<()> = std::sync::Mutex::new(());

    struct LatchGuard {
        previous: bool,
        _serial: std::sync::MutexGuard<'static, ()>,
    }

    impl LatchGuard {
        fn set(disabled: bool) -> Self {
            let serial = LATCH.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
            let previous = owner_role_workspace_execution_disabled();
            set_owner_role_workspace_execution_disabled(disabled);
            Self {
                previous,
                _serial: serial,
            }
        }
    }

    impl Drop for LatchGuard {
        fn drop(&mut self) {
            set_owner_role_workspace_execution_disabled(self.previous);
        }
    }

    fn workspace_resource(owner: Uuid) -> Resource {
        Resource::new(resources::WORKSPACE)
            .with_id(Uuid::now_v7())
            .with_owner(owner)
    }

    fn actor(user_id: Uuid, deployment_owner: bool) -> Actor {
        Actor {
            deployment_owner,
            ..Actor::user(user_id)
        }
    }

    #[test]
    fn unset_posture_keeps_the_single_site_wildcard() {
        let _latch = LatchGuard::set(false);
        let grants = deployment_owner_grants();
        assert_eq!(grants.len(), 1);
        assert!(grants[0].matches(Action::Connect, resources::WORKSPACE));
        assert!(grants[0].matches(Action::Read, "anything_at_all"));
    }

    #[test]
    fn disabled_posture_strips_only_workspace_connect_from_the_wildcard() {
        let _latch = LatchGuard::set(true);
        let grants = deployment_owner_grants();
        // One grant per action except connect; nothing else.
        assert_eq!(grants.len(), Action::ALL.len() - 1);
        assert!(
            !grants
                .iter()
                .any(|grant| grant.matches(Action::Connect, resources::WORKSPACE)),
            "(workspace, connect) must lose its site-level source"
        );
        // Every other action, on workspace resources AND on free-form
        // resource types, stays wildcard-equivalent.
        for action in Action::ALL {
            if *action == Action::Connect {
                continue;
            }
            assert!(
                grants
                    .iter()
                    .any(|grant| grant.matches(*action, resources::WORKSPACE)),
                "{action} on workspaces must survive"
            );
            assert!(
                grants
                    .iter()
                    .any(|grant| grant.matches(*action, "free_form_type")),
                "{action} on unknown types must survive"
            );
        }
    }

    #[test]
    fn disabled_posture_evaluation_falls_through_the_site_level() {
        let _latch = LatchGuard::set(true);
        let user = Uuid::now_v7();
        let foreign = Uuid::now_v7();
        let deployment_owner = actor(user, true);
        let grants = deployment_owner_grants();

        // Foreign workspace connect: no Site grant fires, and without any
        // lower-level allow the engine denies (previously: wildcard allow).
        let decision = evaluate(
            &deployment_owner,
            &grants,
            Action::Connect,
            &workspace_resource(foreign),
        );
        assert!(decision.is_deny());

        // Own workspace through the pushed User-level owner floor (exactly
        // what `workspaces::resolve_workspace_actor` attaches): the Site
        // level does not fire, the User level does.
        let mut with_floor = grants.clone();
        with_floor.push(Grant::allow(
            Level::User,
            resources::WORKSPACE,
            "*",
            None,
        ));
        let decision = evaluate(
            &deployment_owner,
            &with_floor,
            Action::Connect,
            &workspace_resource(user),
        );
        assert!(decision.is_allow());

        // Every other owner privilege is untouched.
        let decision = evaluate(
            &deployment_owner,
            &grants,
            Action::Read,
            &workspace_resource(foreign),
        );
        assert!(decision.is_allow());
        let decision = evaluate(
            &deployment_owner,
            &grants,
            Action::Delete,
            &Resource::new("api_token"),
        );
        assert!(decision.is_allow());
    }

    #[test]
    fn explicit_denies_still_outrank_lower_level_allows() {
        // The expansion must not have changed ladder semantics: an explicit
        // Org deny beats an OrgMember ACL/User allow exactly as before.
        let _latch = LatchGuard::set(true);
        let user = Uuid::now_v7();
        let organization = Uuid::now_v7();
        let mut subject = actor(user, false);
        subject.memberships.push(organization);
        let grants = vec![
            Grant::deny(Level::Org, resources::WORKSPACE, "connect", Some(organization)),
            Grant::allow(Level::User, resources::WORKSPACE, "*", None),
        ];
        let resource = Resource::new(resources::WORKSPACE)
            .with_id(Uuid::now_v7())
            .with_owner(user)
            .in_org(organization);
        let decision = evaluate(&subject, &grants, Action::Connect, &resource);
        assert!(decision.is_deny());
    }

    #[test]
    fn owner_role_wildcard_rows_are_rewritten_pair_free() {
        let _latch = LatchGuard::set(true);
        // The seeded mirror `*`/`*` row: keeps every action except connect.
        let expanded = owner_role_site_grants("*", "*");
        assert_eq!(expanded.len(), Action::ALL.len() - 1);
        assert!(!expanded.iter().any(|g| g.matches(Action::Connect, "workspace")));
        assert!(expanded.iter().all(|g| g.level == Level::Site
            && g.effect == Effect::Allow
            && g.org.is_none()));
        // The pure pair rows vanish.
        assert!(owner_role_site_grants("*", "connect").is_empty());
        assert!(owner_role_site_grants("workspace", "connect").is_empty());
        // A workspace-type wildcard keeps its non-connect actions.
        let workspace_row = owner_role_site_grants("workspace", "*");
        assert_eq!(workspace_row.len(), Action::ALL.len() - 1);
        assert!(workspace_row
            .iter()
            .all(|g| g.resource_type == resources::WORKSPACE));
        assert!(!workspace_row.iter().any(|g| g.matches(Action::Connect, "workspace")));
        // Unrelated rows pass through untouched.
        let untouched = owner_role_site_grants("template", "connect");
        assert_eq!(untouched.len(), 1);
        assert_eq!(untouched[0].resource_type, "template");
        assert_eq!(untouched[0].action, "connect");
    }

    #[test]
    fn setter_round_trip_restores_the_posture() {
        let _latch = LatchGuard::set(true);
        assert!(owner_role_workspace_execution_disabled());
        set_owner_role_workspace_execution_disabled(false);
        assert!(!owner_role_workspace_execution_disabled());
    }
}
