//! Returning-user OIDC reconciliation (spec 10 group sync).
//!
//! Every successful OIDC callback (and every provisioning) runs
//! [`sync_user`]: it derives the desired organization/group/role state from
//! the verified claims, diffs it against the user's *synced* rows in the
//! users/roles stores, and applies the result in one transaction:
//!
//! * **joiners** — claim-mapped memberships/assignments that do not exist
//!   yet are inserted tagged `source = 'oidc'` (migration 0043).
//! * **movers** — a claim set that swaps organization A for organization B
//!   appears as a leave of A plus a join of B in the same plan; role
//!   assignments move with their organization.
//! * **leavers** — synced rows the claims no longer justify are deleted,
//!   but **only** rows carrying `source = 'oidc'`. Rows tagged `user`
//!   (admin grants, provisioning defaults, an admin's rewrite of the role
//!   set via `PUT .../members/{user}/roles`, which re-materializes rows as
//!   manual) are preserved forever by this sync.
//! * **suspension / deprovisioning** — with
//!   `oidc.group_sync.suspend_unassigned`, a returning user whose claims
//!   match no binding while previously synced grants exist is suspended
//!   (status trail, session/key revocation, audit) — unless they hold the
//!   site-scope `owner` role, which reconciliation never touches.
//!
//! The pure half ([`plan`] / [`desired_from_claims`]) is unit-tested without
//! a database; the store half is exercised by `tests/oidc_reconcile_pg.rs`.
//! This module deliberately carries its own SQL against the shared
//! `users`/`organizations`/`groups`/`roles` tables instead of extending
//! `users::store`, so the users lane owns its surface and this lane owns the
//! sync surface (coordination is via `reports/oidc-reconciliation-lane.md`).

use serde_json::{Value, json};
use sqlx::{PgPool, Row};
use std::collections::BTreeSet;
use uuid::Uuid;

use crate::{
    audit::{AuditAction, AuditEvent, AuditRecorder, AuditResource, AuditResourceType, AuditUser},
    authn::store::{StoreError, StoreHandle, UserRecord},
    authorization::invalidate_role_cache,
};

use super::{
    OidcSettings,
    claims::{claim_path, claim_string},
    group_matches,
    provider::ProviderError,
};

/// One `CLAIM_GROUP=ORG:GROUP` binding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupBinding {
    /// Claim group whose presence drives the binding (matched with the same
    /// exact-or-final-path-segment rule as `oidc.allowed_groups`).
    pub claim_group: String,
    /// Destination organization name.
    pub organization: String,
    /// Destination group name inside that organization.
    pub group: String,
}

/// One `CLAIM_GROUP=ORG:ROLE[+ROLE...]` binding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoleBinding {
    /// Claim group whose presence drives the binding.
    pub claim_group: String,
    /// Organization scope of the roles.
    pub organization: String,
    /// Role names (builtin or custom, resolved by name at login).
    pub roles: Vec<String>,
}

/// Effective, parsed group-sync configuration.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct GroupSyncSettings {
    /// Master toggle (`oidc.group_sync.enabled`).
    pub enabled: bool,
    /// Claim-group → group bindings.
    pub group_bindings: Vec<GroupBinding>,
    /// Claim-group → role bindings.
    pub role_bindings: Vec<RoleBinding>,
    /// Claim field carrying organization keys (`organization_field`).
    pub organization_field: Option<String>,
    /// Claim organization value → organization name bindings.
    pub organization_mapping: Vec<(String, String)>,
    /// Default organization for provisioned accounts.
    pub default_organization: Option<String>,
    /// Auto-create missing destination groups.
    pub auto_create_groups: bool,
    /// Suspend users whose claims lost every binding.
    pub suspend_unassigned: bool,
}

impl GroupSyncSettings {
    /// Parse the deployment section, failing closed on malformed mapping
    /// entries (the boot path refuses to mount a half-configured sync).
    ///
    /// # Errors
    ///
    /// [`ProviderError::Configuration`] on any malformed entry.
    pub fn from_config(
        config: &libredev_config::OidcGroupSyncConfig,
    ) -> Result<Self, ProviderError> {
        Ok(Self {
            enabled: config.enabled,
            group_bindings: parse_group_bindings(config.group_mapping.as_deref())?,
            role_bindings: parse_role_bindings(config.role_mapping.as_deref())?,
            organization_field: config.organization_field.clone(),
            organization_mapping: parse_org_mapping(config.organization_mapping.as_deref())?,
            default_organization: config.default_organization.clone(),
            auto_create_groups: config.auto_create_groups,
            suspend_unassigned: config.suspend_unassigned,
        })
    }
}

/// Split mapping entries on commas and spaces (names may contain `/`, `-`,
/// `_`, `:`, and `+` but not whitespace or commas — consistent with
/// `oidc.group_mapping`).
fn entries(raw: &str) -> impl Iterator<Item = &str> {
    raw.split([',', ' '])
        .map(str::trim)
        .filter(|entry| !entry.is_empty())
}

fn parse_group_bindings(raw: Option<&str>) -> Result<Vec<GroupBinding>, ProviderError> {
    let Some(raw) = raw.filter(|raw| !raw.trim().is_empty()) else {
        return Ok(Vec::new());
    };
    entries(raw)
        .map(|entry| {
            let (claim_group, target) = entry.split_once('=').ok_or_else(|| {
                ProviderError::Configuration(format!(
                    "oidc.group_sync.group_mapping entry '{entry}' is not CLAIM_GROUP=ORG:GROUP"
                ))
            })?;
            let (organization, group) = target.split_once(':').ok_or_else(|| {
                ProviderError::Configuration(format!(
                    "oidc.group_sync.group_mapping entry '{entry}' is missing ':GROUP'"
                ))
            })?;
            if claim_group.trim().is_empty()
                || organization.trim().is_empty()
                || group.trim().is_empty()
            {
                return Err(ProviderError::Configuration(format!(
                    "oidc.group_sync.group_mapping entry '{entry}' has an empty part"
                )));
            }
            Ok(GroupBinding {
                claim_group: claim_group.trim().to_owned(),
                organization: organization.trim().to_owned(),
                group: group.trim().to_owned(),
            })
        })
        .collect()
}

fn parse_role_bindings(raw: Option<&str>) -> Result<Vec<RoleBinding>, ProviderError> {
    let Some(raw) = raw.filter(|raw| !raw.trim().is_empty()) else {
        return Ok(Vec::new());
    };
    entries(raw)
        .map(|entry| {
            let (claim_group, target) = entry.split_once('=').ok_or_else(|| {
                ProviderError::Configuration(format!(
                    "oidc.group_sync.role_mapping entry '{entry}' is not CLAIM_GROUP=ORG:ROLE[+ROLE]"
                ))
            })?;
            let (organization, roles) = target.split_once(':').ok_or_else(|| {
                ProviderError::Configuration(format!(
                    "oidc.group_sync.role_mapping entry '{entry}' is missing ':ROLE'"
                ))
            })?;
            let roles: Vec<String> = roles
                .split('+')
                .map(str::trim)
                .filter(|role| !role.is_empty())
                .map(str::to_owned)
                .collect();
            if claim_group.trim().is_empty() || organization.trim().is_empty() || roles.is_empty() {
                return Err(ProviderError::Configuration(format!(
                    "oidc.group_sync.role_mapping entry '{entry}' has an empty part"
                )));
            }
            Ok(RoleBinding {
                claim_group: claim_group.trim().to_owned(),
                organization: organization.trim().to_owned(),
                roles,
            })
        })
        .collect()
}

fn parse_org_mapping(raw: Option<&str>) -> Result<Vec<(String, String)>, ProviderError> {
    let Some(raw) = raw.filter(|raw| !raw.trim().is_empty()) else {
        return Ok(Vec::new());
    };
    entries(raw)
        .map(|entry| {
            let (claim_org, organization) = entry.split_once('=').ok_or_else(|| {
                ProviderError::Configuration(format!(
                    "oidc.group_sync.organization_mapping entry '{entry}' is not CLAIM_ORG=ORGANIZATION"
                ))
            })?;
            if claim_org.trim().is_empty() || organization.trim().is_empty() {
                return Err(ProviderError::Configuration(format!(
                    "oidc.group_sync.organization_mapping entry '{entry}' has an empty part"
                )));
            }
            Ok((claim_org.trim().to_owned(), organization.trim().to_owned()))
        })
        .collect()
}

/// What the verified claims justify right now. Names are libredev-side
/// organization/group/role names in stable first-seen order.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DesiredState {
    /// Organizations the user must be a member of.
    pub organizations: Vec<String>,
    /// `(organization, group)` memberships the user must hold.
    pub groups: Vec<(String, String)>,
    /// `(organization, role)` assignments the user must hold.
    pub roles: Vec<(String, String)>,
}

impl DesiredState {
    #[must_use]
    fn is_empty(&self) -> bool {
        self.organizations.is_empty() && self.groups.is_empty() && self.roles.is_empty()
    }
}

/// The user's stored rows, split by provenance, plus the guard facts.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CurrentState {
    /// `organization_members` rows tagged `oidc` (organization names).
    pub synced_organizations: Vec<String>,
    /// `organization_members` rows with any other tag.
    pub manual_organizations: Vec<String>,
    /// `group_members` rows tagged `oidc` as `(organization, group)`.
    pub synced_groups: Vec<(String, String)>,
    /// `group_members` rows with any other tag.
    pub manual_groups: Vec<(String, String)>,
    /// Org-scope `role_assignments` rows tagged `oidc`.
    pub synced_roles: Vec<(String, String)>,
    /// Org-scope `role_assignments` rows with any other tag.
    pub manual_roles: Vec<(String, String)>,
    /// The user row is `active` (suspension only applies to active users).
    pub active: bool,
    /// The user holds the site-scope `owner` role (never suspended).
    pub site_owner: bool,
}

/// The mutation set produced by [`plan`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReconcilePlan {
    /// Organizations to join (tagged `oidc`).
    pub join_organizations: Vec<String>,
    /// Synced organizations to leave.
    pub leave_organizations: Vec<String>,
    /// `(organization, group)` memberships to add.
    pub join_groups: Vec<(String, String)>,
    /// Synced `(organization, group)` memberships to remove.
    pub leave_groups: Vec<(String, String)>,
    /// `(organization, role)` assignments to grant.
    pub grant_roles: Vec<(String, String)>,
    /// Synced `(organization, role)` assignments to revoke.
    pub revoke_roles: Vec<(String, String)>,
    /// Suspend the user (leaver with no remaining binding).
    pub suspend: bool,
}

impl ReconcilePlan {
    /// True when nothing would change, so callers can skip audit events.
    #[must_use]
    pub fn is_noop(&self) -> bool {
        self == &Self::default()
    }
}

/// Pure diff: joins cover everything desired but not present under *any*
/// provenance; removals cover only synced rows the claims no longer
/// justify. Manual rows are invisible to the removal side by construction.
#[must_use]
pub fn plan(
    current: &CurrentState,
    desired: &DesiredState,
    suspend_enabled: bool,
) -> ReconcilePlan {
    let mut out = ReconcilePlan::default();
    let held_organizations: BTreeSet<&String> = current
        .synced_organizations
        .iter()
        .chain(current.manual_organizations.iter())
        .collect();
    out.join_organizations = desired
        .organizations
        .iter()
        .filter(|org| !held_organizations.contains(org))
        .cloned()
        .collect();
    let desired_organizations: BTreeSet<&String> = desired.organizations.iter().collect();
    out.leave_organizations = current
        .synced_organizations
        .iter()
        .filter(|org| !desired_organizations.contains(org))
        .cloned()
        .collect();

    let held_groups: BTreeSet<&(String, String)> = current
        .synced_groups
        .iter()
        .chain(current.manual_groups.iter())
        .collect();
    out.join_groups = desired
        .groups
        .iter()
        .filter(|target| !held_groups.contains(target))
        .cloned()
        .collect();
    let desired_groups: BTreeSet<&(String, String)> = desired.groups.iter().collect();
    out.leave_groups = current
        .synced_groups
        .iter()
        .filter(|target| !desired_groups.contains(target))
        .cloned()
        .collect();

    let held_roles: BTreeSet<&(String, String)> = current
        .synced_roles
        .iter()
        .chain(current.manual_roles.iter())
        .collect();
    out.grant_roles = desired
        .roles
        .iter()
        .filter(|target| !held_roles.contains(target))
        .cloned()
        .collect();
    let desired_roles: BTreeSet<&(String, String)> = desired.roles.iter().collect();
    out.revoke_roles = current
        .synced_roles
        .iter()
        .filter(|target| !desired_roles.contains(target))
        .cloned()
        .collect();

    // Suspension is a deprovisioning signal: it fires only when the claims
    // produced no binding at all, the account previously received synced
    // grants (so this sync owns its lifecycle), the account is active, and
    // no site owner is being locked out.
    out.suspend = suspend_enabled
        && desired.is_empty()
        && current.active
        && !current.site_owner
        && !(current.synced_organizations.is_empty()
            && current.synced_groups.is_empty()
            && current.synced_roles.is_empty());
    out
}

/// Compute the desired state from merged, verified claims.
///
/// Organization claim values pass through `organization_mapping`
/// case-insensitively when one is configured (unmapped values are dropped —
/// a stale claim must never invent an organization); with no mapping the
/// values are used verbatim. Group/role bindings contribute their
/// destination organization to the desired memberships, which is what makes
/// movers leave the old organization once their claim group moved.
#[must_use]
pub fn desired_from_claims(
    settings: &GroupSyncSettings,
    groups: &[String],
    claims: &Value,
) -> DesiredState {
    let mut desired = DesiredState::default();
    if !settings.enabled {
        return desired;
    }
    if let Some(field) = settings.organization_field.as_deref() {
        for value in claim_values(claims, field) {
            if settings.organization_mapping.is_empty() {
                push_unique(&mut desired.organizations, value);
                continue;
            }
            match settings
                .organization_mapping
                .iter()
                .find(|(claim_org, _)| claim_org.eq_ignore_ascii_case(&value))
            {
                Some((_, organization)) => {
                    push_unique(&mut desired.organizations, organization.clone());
                }
                None => {
                    tracing::debug!(
                        claim_org = %value,
                        "oidc sync: organization claim has no mapping; ignored"
                    );
                }
            }
        }
    }
    for binding in &settings.group_bindings {
        if !group_matches(groups, &binding.claim_group) {
            continue;
        }
        push_unique(&mut desired.organizations, binding.organization.clone());
        push_unique(
            &mut desired.groups,
            (binding.organization.clone(), binding.group.clone()),
        );
    }
    for binding in &settings.role_bindings {
        if !group_matches(groups, &binding.claim_group) {
            continue;
        }
        push_unique(&mut desired.organizations, binding.organization.clone());
        for role in &binding.roles {
            push_unique(
                &mut desired.roles,
                (binding.organization.clone(), role.clone()),
            );
        }
    }
    desired
}

/// Array-or-scalar string values of a claim path (the group-field shape).
fn claim_values(claims: &Value, path: &str) -> Vec<String> {
    let Some(value) = claim_path(claims, path) else {
        return Vec::new();
    };
    match value {
        Value::Array(items) => items
            .iter()
            .filter_map(claim_string)
            .filter(|item| !item.trim().is_empty())
            .collect(),
        other => claim_string(other).into_iter().collect(),
    }
}

fn push_unique<T: PartialEq>(list: &mut Vec<T>, value: T) {
    if !list.contains(&value) {
        list.push(value);
    }
}

/// Summary of one applied sync, shaped into the audit event and returned to
/// the callback for logging.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SyncOutcome {
    /// The mutation plan that was applied.
    pub plan: ReconcilePlan,
    /// Destination groups auto-created during this sync.
    pub created_groups: Vec<(String, String)>,
    /// Targets skipped because the named organization, group, or role does
    /// not exist (`auto_create_groups` off, or unknown role/org).
    pub skipped: Vec<String>,
    /// The default-organization membership granted to a provisioned account.
    pub default_organization: Option<String>,
}

/// Apply the claim-derived state to one user against the shared users,
/// organizations, groups, and roles tables in a single transaction, then
/// audit. Suspension additionally revokes sessions through `auth_store`
/// after the commit (the same split the users lane's status pipeline uses).
///
/// A failure rolls the whole plan back: the caller (the OIDC callback)
/// logs it and lets the login continue on existing grants, retrying the
/// diff on the next login.
///
/// # Errors
///
/// Store failures surface as [`StoreError::Internal`]; the callback logs
/// them and continues (except the suspension refusal, which is a decision,
/// not a failure).
pub async fn sync_user(
    db: &PgPool,
    settings: &OidcSettings,
    auth_store: &StoreHandle,
    audit: &AuditRecorder,
    user: &UserRecord,
    claims: &Value,
    groups: &[String],
    provisioned: bool,
    ip: &str,
    user_agent: &str,
) -> Result<SyncOutcome, StoreError> {
    let sync = &settings.group_sync;
    if !sync.enabled && !provisioned {
        return Ok(SyncOutcome::default());
    }
    let desired = desired_from_claims(sync, groups, claims);
    let mut tx = db
        .begin()
        .await
        .map_err(|error| StoreError::Internal(error.to_string()))?;
    let current = load_current_state(&mut tx, user.id).await?;
    let mut outcome = SyncOutcome {
        plan: plan(&current, &desired, sync.suspend_unassigned),
        ..SyncOutcome::default()
    };

    if provisioned {
        outcome.default_organization =
            ensure_default_membership(&mut tx, user.id, sync.default_organization.as_deref())
                .await?;
    }

    if sync.enabled {
        // Resolve names to ids first; unresolved destinations are skipped and
        // audited rather than provisioning infrastructure as a side effect
        // of a typo'd mapping (groups excepted, per `auto_create_groups`).
        // The plan is snapshotted so application can grow `outcome` while
        // iterating it.
        let plan = outcome.plan.clone();
        for name in &plan.join_organizations {
            match resolve_organization_id(&mut tx, name).await? {
                Some(id) => join_organization(&mut tx, id, user.id).await?,
                None => outcome.skipped.push(format!("organization {name}")),
            }
        }
        for name in &plan.leave_organizations {
            if let Some(id) = resolve_organization_id(&mut tx, name).await? {
                leave_organization(&mut tx, id, user.id).await?;
            }
        }
        for (org_name, group_name) in &plan.join_groups {
            let Some(org_id) = resolve_organization_id(&mut tx, org_name).await? else {
                outcome
                    .skipped
                    .push(format!("group {org_name}/{group_name}"));
                continue;
            };
            let group_id = match resolve_group_id(&mut tx, org_id, group_name).await? {
                Some(id) => id,
                None if sync.auto_create_groups => {
                    let id = create_group_tx(&mut tx, org_id, group_name).await?;
                    outcome
                        .created_groups
                        .push((org_name.clone(), group_name.clone()));
                    id
                }
                None => {
                    outcome
                        .skipped
                        .push(format!("group {org_name}/{group_name}"));
                    continue;
                }
            };
            join_group(&mut tx, group_id, user.id).await?;
        }
        for (org_name, group_name) in &plan.leave_groups {
            if let Some(org_id) = resolve_organization_id(&mut tx, org_name).await? {
                leave_group(&mut tx, org_id, group_name, user.id).await?;
            }
        }
        for (org_name, role_name) in &plan.grant_roles {
            let Some(org_id) = resolve_organization_id(&mut tx, org_name).await? else {
                outcome.skipped.push(format!("role {org_name}/{role_name}"));
                continue;
            };
            // Builtin and custom roles resolve identically: org-scope rows
            // in `roles` by name (custom roles are "completed" rows here).
            let Some(role_id) = resolve_org_role_id(&mut tx, org_id, role_name).await? else {
                outcome.skipped.push(format!("role {org_name}/{role_name}"));
                continue;
            };
            grant_role(&mut tx, role_id, org_id, user.id).await?;
        }
        for (org_name, role_name) in &plan.revoke_roles {
            if let Some(org_id) = resolve_organization_id(&mut tx, org_name).await? {
                revoke_role(&mut tx, org_id, role_name, user.id).await?;
            }
        }
    }

    if outcome.plan.suspend {
        suspend_user_tx(&mut tx, user.id).await?;
    }

    let changed = !outcome.plan.is_noop()
        || !outcome.created_groups.is_empty()
        || outcome.default_organization.is_some();
    if changed {
        record_sync_audit(audit, &mut tx, user, ip, user_agent, &outcome).await?;
    }
    tx.commit()
        .await
        .map_err(|error| StoreError::Internal(error.to_string()))?;

    if outcome.plan.suspend {
        // Suspension takes credential effect immediately (spec 10
        // revocation matrix); the durable `api_keys` half already went in
        // with the transaction.
        if let Err(error) = auth_store.revoke_all_for_user(user.id).await {
            tracing::warn!(%error, user_id = %user.id, "oidc sync suspension session revocation failed");
        }
    }
    if changed {
        invalidate_role_cache();
    }
    Ok(outcome)
}

// ---------------------------------------------------------------------------
// Store reads/writes (this lane's SQL over the shared tables)
// ---------------------------------------------------------------------------

const SELECT_SYNCED_ORGANIZATIONS: &str = "
    SELECT o.name FROM organization_members om
      JOIN organizations o ON o.id = om.organization_id AND o.deleted_at IS NULL
     WHERE om.user_id = $1 AND om.source = 'oidc'
     ORDER BY o.name";

const SELECT_MANUAL_ORGANIZATIONS: &str = "
    SELECT o.name FROM organization_members om
      JOIN organizations o ON o.id = om.organization_id AND o.deleted_at IS NULL
     WHERE om.user_id = $1 AND om.source <> 'oidc'
     ORDER BY o.name";

const SELECT_SYNCED_GROUPS: &str = "
    SELECT o.name AS org, g.name AS grp FROM group_members gm
      JOIN groups g ON g.id = gm.group_id AND g.deleted_at IS NULL
      JOIN organizations o ON o.id = g.organization_id AND o.deleted_at IS NULL
     WHERE gm.user_id = $1 AND gm.source = 'oidc'
     ORDER BY o.name, g.name";

const SELECT_MANUAL_GROUPS: &str = "
    SELECT o.name AS org, g.name AS grp FROM group_members gm
      JOIN groups g ON g.id = gm.group_id AND g.deleted_at IS NULL
      JOIN organizations o ON o.id = g.organization_id AND o.deleted_at IS NULL
     WHERE gm.user_id = $1 AND gm.source <> 'oidc'
     ORDER BY o.name, g.name";

const SELECT_SYNCED_ROLES: &str = "
    SELECT o.name AS org, r.name AS role_name FROM role_assignments ra
      JOIN roles r ON r.id = ra.role_id AND r.deleted_at IS NULL
        AND r.organization_id = ra.organization_id
      JOIN organizations o ON o.id = ra.organization_id AND o.deleted_at IS NULL
     WHERE ra.user_id = $1 AND ra.source = 'oidc'
     ORDER BY o.name, r.name";

const SELECT_MANUAL_ROLES: &str = "
    SELECT o.name AS org, r.name AS role_name FROM role_assignments ra
      JOIN roles r ON r.id = ra.role_id AND r.deleted_at IS NULL
        AND r.organization_id = ra.organization_id
      JOIN organizations o ON o.id = ra.organization_id AND o.deleted_at IS NULL
     WHERE ra.user_id = $1 AND ra.source <> 'oidc'
     ORDER BY o.name, r.name";

const SELECT_USER_ACTIVE: &str =
    "SELECT status = 'active' AS active FROM users WHERE id = $1 AND deleted_at IS NULL";

const SELECT_SITE_OWNER: &str = "
    SELECT EXISTS (SELECT 1 FROM role_assignments ra
      JOIN roles r ON r.id = ra.role_id
     WHERE ra.user_id = $1 AND r.deleted_at IS NULL
       AND ra.organization_id = $2 AND r.organization_id IS NULL
       AND lower(r.name) = 'owner') AS owned";

type Tx<'a> = sqlx::Transaction<'a, sqlx::Postgres>;

async fn group_pairs(
    tx: &mut Tx<'_>,
    sql: &'static str,
    user_id: Uuid,
) -> Result<Vec<(String, String)>, StoreError> {
    let rows = sqlx::query(sql)
        .bind(user_id)
        .fetch_all(&mut **tx)
        .await
        .map_err(|error| StoreError::Internal(error.to_string()))?;
    Ok(rows
        .into_iter()
        .map(|row| (row.get("org"), row.get("grp")))
        .collect())
}

async fn role_pairs(
    tx: &mut Tx<'_>,
    sql: &'static str,
    user_id: Uuid,
) -> Result<Vec<(String, String)>, StoreError> {
    let rows = sqlx::query(sql)
        .bind(user_id)
        .fetch_all(&mut **tx)
        .await
        .map_err(|error| StoreError::Internal(error.to_string()))?;
    Ok(rows
        .into_iter()
        .map(|row| (row.get("org"), row.get("role_name")))
        .collect())
}

async fn organization_names(
    tx: &mut Tx<'_>,
    sql: &'static str,
    user_id: Uuid,
) -> Result<Vec<String>, StoreError> {
    let rows = sqlx::query(sql)
        .bind(user_id)
        .fetch_all(&mut **tx)
        .await
        .map_err(|error| StoreError::Internal(error.to_string()))?;
    Ok(rows.into_iter().map(|row| row.get("name")).collect())
}

async fn load_current_state(tx: &mut Tx<'_>, user_id: Uuid) -> Result<CurrentState, StoreError> {
    let synced_organizations = organization_names(tx, SELECT_SYNCED_ORGANIZATIONS, user_id).await?;
    let manual_organizations = organization_names(tx, SELECT_MANUAL_ORGANIZATIONS, user_id).await?;
    let synced_groups = group_pairs(tx, SELECT_SYNCED_GROUPS, user_id).await?;
    let manual_groups = group_pairs(tx, SELECT_MANUAL_GROUPS, user_id).await?;
    let synced_roles = role_pairs(tx, SELECT_SYNCED_ROLES, user_id).await?;
    let manual_roles = role_pairs(tx, SELECT_MANUAL_ROLES, user_id).await?;
    let active = sqlx::query(SELECT_USER_ACTIVE)
        .bind(user_id)
        .fetch_optional(&mut **tx)
        .await
        .map_err(|error| StoreError::Internal(error.to_string()))?
        .is_some_and(|row| row.get("active"));
    let site_owner = sqlx::query(SELECT_SITE_OWNER)
        .bind(user_id)
        .bind(crate::users::SITE_ROLE_SENTINEL)
        .fetch_one(&mut **tx)
        .await
        .map_err(|error| StoreError::Internal(error.to_string()))?
        .get("owned");
    Ok(CurrentState {
        synced_organizations,
        manual_organizations,
        synced_groups,
        manual_groups,
        synced_roles,
        manual_roles,
        active,
        site_owner,
    })
}

const SELECT_ORGANIZATION_ID: &str =
    "SELECT id FROM organizations WHERE lower(name) = lower($1) AND deleted_at IS NULL";

async fn resolve_organization_id(tx: &mut Tx<'_>, name: &str) -> Result<Option<Uuid>, StoreError> {
    Ok(sqlx::query(SELECT_ORGANIZATION_ID)
        .bind(name)
        .fetch_optional(&mut **tx)
        .await
        .map_err(|error| StoreError::Internal(error.to_string()))?
        .map(|row| row.get("id")))
}

const SELECT_GROUP_ID: &str = "
    SELECT id FROM groups
     WHERE organization_id = $1 AND lower(name) = lower($2) AND deleted_at IS NULL";

async fn resolve_group_id(
    tx: &mut Tx<'_>,
    organization_id: Uuid,
    name: &str,
) -> Result<Option<Uuid>, StoreError> {
    Ok(sqlx::query(SELECT_GROUP_ID)
        .bind(organization_id)
        .bind(name)
        .fetch_optional(&mut **tx)
        .await
        .map_err(|error| StoreError::Internal(error.to_string()))?
        .map(|row| row.get("id")))
}

const INSERT_OIDC_GROUP: &str = "
    INSERT INTO groups (organization_id, name, display_name, source)
    VALUES ($1, $2, $2, 'oidc') RETURNING id";

async fn create_group_tx(
    tx: &mut Tx<'_>,
    organization_id: Uuid,
    name: &str,
) -> Result<Uuid, StoreError> {
    let row = sqlx::query(INSERT_OIDC_GROUP)
        .bind(organization_id)
        .bind(name)
        .fetch_one(&mut **tx)
        .await
        .map_err(|error| StoreError::Internal(error.to_string()))?;
    Ok(row.get("id"))
}

const SELECT_ORG_ROLE_ID: &str = "
    SELECT id FROM roles
     WHERE organization_id = $1 AND lower(name) = lower($2) AND deleted_at IS NULL";

async fn resolve_org_role_id(
    tx: &mut Tx<'_>,
    organization_id: Uuid,
    name: &str,
) -> Result<Option<Uuid>, StoreError> {
    Ok(sqlx::query(SELECT_ORG_ROLE_ID)
        .bind(organization_id)
        .bind(name)
        .fetch_optional(&mut **tx)
        .await
        .map_err(|error| StoreError::Internal(error.to_string()))?
        .map(|row| row.get("id")))
}

const INSERT_ORGANIZATION_MEMBER: &str = "
    INSERT INTO organization_members (organization_id, user_id, source)
    VALUES ($1, $2, 'oidc')
    ON CONFLICT (user_id, organization_id) DO NOTHING";

async fn join_organization(
    tx: &mut Tx<'_>,
    organization_id: Uuid,
    user_id: Uuid,
) -> Result<(), StoreError> {
    sqlx::query(INSERT_ORGANIZATION_MEMBER)
        .bind(organization_id)
        .bind(user_id)
        .execute(&mut **tx)
        .await
        .map_err(|error| StoreError::Internal(error.to_string()))?;
    Ok(())
}

const DELETE_SYNCED_ORG_ROLE_ASSIGNMENTS: &str = "
    DELETE FROM role_assignments
     WHERE organization_id = $1 AND user_id = $2 AND source = 'oidc'";

const DELETE_SYNCED_ORGANIZATION_MEMBER: &str = "
    DELETE FROM organization_members
     WHERE organization_id = $1 AND user_id = $2 AND source = 'oidc'";

async fn leave_organization(
    tx: &mut Tx<'_>,
    organization_id: Uuid,
    user_id: Uuid,
) -> Result<(), StoreError> {
    // A mover leaves the scope's synced half entirely: synced assignments
    // inside the organization cannot meaningfully survive losing its
    // membership. Manual rows stay — a manual membership row keeps the user
    // in scope and the source guards keep their assignments.
    sqlx::query(DELETE_SYNCED_ORG_ROLE_ASSIGNMENTS)
        .bind(organization_id)
        .bind(user_id)
        .execute(&mut **tx)
        .await
        .map_err(|error| StoreError::Internal(error.to_string()))?;
    sqlx::query(DELETE_SYNCED_ORGANIZATION_MEMBER)
        .bind(organization_id)
        .bind(user_id)
        .execute(&mut **tx)
        .await
        .map_err(|error| StoreError::Internal(error.to_string()))?;
    Ok(())
}

const INSERT_GROUP_MEMBER: &str = "
    INSERT INTO group_members (group_id, user_id, source)
    VALUES ($1, $2, 'oidc') ON CONFLICT (user_id, group_id) DO NOTHING";

async fn join_group(tx: &mut Tx<'_>, group_id: Uuid, user_id: Uuid) -> Result<(), StoreError> {
    sqlx::query(INSERT_GROUP_MEMBER)
        .bind(group_id)
        .bind(user_id)
        .execute(&mut **tx)
        .await
        .map_err(|error| StoreError::Internal(error.to_string()))?;
    Ok(())
}

const DELETE_SYNCED_GROUP_MEMBER: &str = "
    DELETE FROM group_members
     WHERE user_id = $1 AND source = 'oidc'
       AND group_id IN (SELECT id FROM groups
                        WHERE organization_id = $2 AND lower(name) = lower($3)
                          AND deleted_at IS NULL)";

async fn leave_group(
    tx: &mut Tx<'_>,
    organization_id: Uuid,
    group_name: &str,
    user_id: Uuid,
) -> Result<(), StoreError> {
    sqlx::query(DELETE_SYNCED_GROUP_MEMBER)
        .bind(user_id)
        .bind(organization_id)
        .bind(group_name)
        .execute(&mut **tx)
        .await
        .map_err(|error| StoreError::Internal(error.to_string()))?;
    Ok(())
}

const INSERT_ROLE_ASSIGNMENT: &str = "
    INSERT INTO role_assignments (role_id, user_id, organization_id, source)
    VALUES ($1, $2, $3, 'oidc') ON CONFLICT DO NOTHING";

async fn grant_role(
    tx: &mut Tx<'_>,
    role_id: Uuid,
    organization_id: Uuid,
    user_id: Uuid,
) -> Result<(), StoreError> {
    sqlx::query(INSERT_ROLE_ASSIGNMENT)
        .bind(role_id)
        .bind(user_id)
        .bind(organization_id)
        .execute(&mut **tx)
        .await
        .map_err(|error| StoreError::Internal(error.to_string()))?;
    Ok(())
}

const DELETE_SYNCED_ROLE_ASSIGNMENT: &str = "
    DELETE FROM role_assignments
     WHERE user_id = $1 AND organization_id = $2 AND source = 'oidc'
       AND role_id IN (SELECT id FROM roles
                       WHERE organization_id = $2 AND lower(name) = lower($3))";

async fn revoke_role(
    tx: &mut Tx<'_>,
    organization_id: Uuid,
    role_name: &str,
    user_id: Uuid,
) -> Result<(), StoreError> {
    sqlx::query(DELETE_SYNCED_ROLE_ASSIGNMENT)
        .bind(user_id)
        .bind(organization_id)
        .bind(role_name)
        .execute(&mut **tx)
        .await
        .map_err(|error| StoreError::Internal(error.to_string()))?;
    Ok(())
}

const SELECT_ORGANIZATION_BY_NAME: &str =
    "SELECT id FROM organizations WHERE lower(name) = lower($1) AND deleted_at IS NULL";

const SELECT_DEFAULT_ORGANIZATION: &str =
    "SELECT id FROM organizations WHERE is_default AND deleted_at IS NULL";

const SELECT_ORGANIZATION_NAME: &str = "SELECT name FROM organizations WHERE id = $1";

const INSERT_MANUAL_ORGANIZATION_MEMBER: &str = "
    INSERT INTO organization_members (organization_id, user_id, source)
    VALUES ($1, $2, 'user')
    ON CONFLICT (user_id, organization_id) DO NOTHING";

/// Provisioning default membership: the configured
/// `oidc.group_sync.default_organization`, else the deployment default
/// organization. Tagged `user` on purpose — provisioning defaults are not a
/// claim binding, so a later claim move never strips a newcomer of their
/// last organization.
async fn ensure_default_membership(
    tx: &mut Tx<'_>,
    user_id: Uuid,
    configured: Option<&str>,
) -> Result<Option<String>, StoreError> {
    let mut row = None;
    if let Some(name) = configured {
        row = sqlx::query(SELECT_ORGANIZATION_BY_NAME)
            .bind(name)
            .fetch_optional(&mut **tx)
            .await
            .map_err(|error| StoreError::Internal(error.to_string()))?;
        if row.is_none() {
            tracing::warn!(
                organization = name,
                "oidc sync: configured default organization does not exist; \
                 falling back to the deployment default"
            );
        }
    }
    if row.is_none() {
        row = sqlx::query(SELECT_DEFAULT_ORGANIZATION)
            .fetch_optional(&mut **tx)
            .await
            .map_err(|error| StoreError::Internal(error.to_string()))?;
    }
    let Some(row) = row else {
        tracing::warn!("oidc sync: no default organization exists; skipping default membership");
        return Ok(None);
    };
    let organization_id: Uuid = row.get("id");
    let name: String = sqlx::query(SELECT_ORGANIZATION_NAME)
        .bind(organization_id)
        .fetch_one(&mut **tx)
        .await
        .map_err(|error| StoreError::Internal(error.to_string()))?
        .get("name");
    sqlx::query(INSERT_MANUAL_ORGANIZATION_MEMBER)
        .bind(organization_id)
        .bind(user_id)
        .execute(&mut **tx)
        .await
        .map_err(|error| StoreError::Internal(error.to_string()))?;
    Ok(Some(name))
}

const UPDATE_SUSPEND: &str = "UPDATE users SET status = 'suspended', updated_at = now() WHERE id = $1 AND deleted_at IS NULL";

const INSERT_STATUS_CHANGE: &str =
    "INSERT INTO user_status_changes (user_id, new_status) VALUES ($1, 'suspended')";

const REVOKE_API_KEYS: &str = "UPDATE api_keys SET revoked_at = now(), updated_at = now() WHERE user_id = $1 AND revoked_at IS NULL";

async fn suspend_user_tx(tx: &mut Tx<'_>, user_id: Uuid) -> Result<(), StoreError> {
    sqlx::query(UPDATE_SUSPEND)
        .bind(user_id)
        .execute(&mut **tx)
        .await
        .map_err(|error| StoreError::Internal(error.to_string()))?;
    sqlx::query(INSERT_STATUS_CHANGE)
        .bind(user_id)
        .execute(&mut **tx)
        .await
        .map_err(|error| StoreError::Internal(error.to_string()))?;
    sqlx::query(REVOKE_API_KEYS)
        .bind(user_id)
        .execute(&mut **tx)
        .await
        .map_err(|error| StoreError::Internal(error.to_string()))?;
    Ok(())
}

/// One `write` audit event on the user resource carrying the whole applied
/// plan, recorded on the mutation transaction so the security trail commits
/// with the changes it describes.
async fn record_sync_audit(
    audit: &AuditRecorder,
    tx: &mut sqlx::PgConnection,
    user: &UserRecord,
    ip: &str,
    user_agent: &str,
    outcome: &SyncOutcome,
) -> Result<(), StoreError> {
    let actor = AuditUser {
        id: user.id,
        username: user.username.clone(),
        name: user.username.clone(),
        avatar_url: String::new(),
        email: user.email.clone(),
        status: format!("{:?}", user.status).to_lowercase(),
    };
    let event = AuditEvent::background(
        AuditAction::Write,
        AuditResource::new(AuditResourceType::User, user.id.to_string())
            .with_target(user.username.clone()),
    )
    .with_ip(ip)
    .with_user_agent(user_agent)
    .with_actor(actor)
    .with_additional(json!({
        "login_type": "oidc",
        "sync": {
            "organizations_joined": outcome.plan.join_organizations,
            "organizations_left": outcome.plan.leave_organizations,
            "groups_joined": outcome.plan.join_groups,
            "groups_left": outcome.plan.leave_groups,
            "roles_granted": outcome.plan.grant_roles,
            "roles_revoked": outcome.plan.revoke_roles,
            "groups_created": outcome.created_groups,
            "skipped": outcome.skipped,
            "default_organization": outcome.default_organization,
            "suspended": outcome.plan.suspend,
        },
    }));
    audit
        .record_tx_or_record(tx, &event)
        .await
        .map(|_joined| ())
        .map_err(|error| StoreError::Internal(format!("audit: {error}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settings() -> GroupSyncSettings {
        GroupSyncSettings {
            enabled: true,
            group_bindings: parse_group_bindings(Some(
                "devs=eng:developers, /ops/oncall=ops:oncall",
            ))
            .expect("bindings"),
            role_bindings: parse_role_bindings(Some(
                "devs=eng:member+auditor, staff=ops:organization-admin",
            ))
            .expect("role bindings"),
            organization_field: Some("orgs".to_owned()),
            organization_mapping: parse_org_mapping(Some("Engineering=eng, Operations=ops"))
                .expect("org mapping"),
            default_organization: None,
            auto_create_groups: true,
            suspend_unassigned: false,
        }
    }

    fn strings(items: &[&str]) -> Vec<String> {
        items.iter().map(|item| (*item).to_owned()).collect()
    }

    #[test]
    fn parses_all_mapping_shapes_and_rejects_malformed() {
        let bindings = &settings().group_bindings;
        assert_eq!(bindings.len(), 2);
        assert_eq!(bindings[0].claim_group, "devs");
        assert_eq!(bindings[1].organization, "ops");
        let roles = &settings().role_bindings;
        assert_eq!(roles[0].roles, strings(&["member", "auditor"]));
        assert_eq!(
            parse_group_bindings(Some("devs")),
            Err(ProviderError::Configuration(
                "oidc.group_sync.group_mapping entry 'devs' is not CLAIM_GROUP=ORG:GROUP"
                    .to_owned()
            ))
        );
        assert!(parse_group_bindings(Some("devs=enggroup")).is_err());
        assert!(parse_group_bindings(Some("=eng:g")).is_err());
        assert!(parse_role_bindings(Some("devs=eng")).is_err());
        assert!(parse_role_bindings(Some("devs=eng:")).is_err());
        assert!(parse_org_mapping(Some("Engineering")).is_err());
        assert_eq!(parse_group_bindings(Some("  ")).unwrap(), Vec::new());
        assert_eq!(parse_group_bindings(None).unwrap(), Vec::new());
    }

    #[test]
    fn desired_follows_org_claims_and_group_bindings() {
        let settings = settings();
        let claims = json!({"orgs": ["Engineering", "Legacy", "operations"]});
        let desired = desired_from_claims(
            &settings,
            &strings(&["devs", "/ops/oncall", "staff"]),
            &claims,
        );
        // org claims: mapped, unmapped dropped, case-insensitive.
        assert_eq!(desired.organizations, strings(&["eng", "ops"]));
        assert_eq!(
            desired.groups,
            vec![
                ("eng".to_owned(), "developers".to_owned()),
                ("ops".to_owned(), "oncall".to_owned())
            ]
        );
        assert_eq!(
            desired.roles,
            vec![
                ("eng".to_owned(), "member".to_owned()),
                ("eng".to_owned(), "auditor".to_owned()),
                ("ops".to_owned(), "organization-admin".to_owned())
            ]
        );
    }

    #[test]
    fn disabled_sync_desires_nothing() {
        let mut settings = settings();
        settings.enabled = false;
        let desired = desired_from_claims(
            &settings,
            &strings(&["devs"]),
            &json!({"orgs": ["Engineering"]}),
        );
        assert_eq!(desired, DesiredState::default());
    }

    #[test]
    fn unmapped_org_claim_never_invents_an_organization() {
        let settings = settings();
        let desired = desired_from_claims(&settings, &[], &json!({"orgs": ["Nonexistent"]}));
        assert!(desired.organizations.is_empty());
        // With no mapping configured, values pass through verbatim.
        let mut passthrough = settings.clone();
        passthrough.organization_mapping.clear();
        let desired = desired_from_claims(&passthrough, &[], &json!({"orgs": "Nonexistent"}));
        assert_eq!(desired.organizations, strings(&["Nonexistent"]));
    }

    #[test]
    fn joiner_mover_and_leaver_diffs() {
        let current = CurrentState {
            synced_organizations: strings(&["eng"]),
            manual_organizations: strings(&["default"]),
            synced_groups: vec![("eng".to_owned(), "developers".to_owned())],
            manual_groups: vec![("default".to_owned(), "admins".to_owned())],
            synced_roles: vec![("eng".to_owned(), "member".to_owned())],
            manual_roles: vec![],
            active: true,
            site_owner: false,
        };
        // Mover: eng -> ops. Plus a brand-new ops group.
        let desired = DesiredState {
            organizations: strings(&["ops"]),
            groups: vec![("ops".to_owned(), "oncall".to_owned())],
            roles: vec![("ops".to_owned(), "member".to_owned())],
        };
        let out = plan(&current, &desired, false);
        assert_eq!(out.join_organizations, strings(&["ops"]));
        assert_eq!(out.leave_organizations, strings(&["eng"]));
        assert_eq!(
            out.join_groups,
            vec![("ops".to_owned(), "oncall".to_owned())]
        );
        assert_eq!(
            out.leave_groups,
            vec![("eng".to_owned(), "developers".to_owned())]
        );
        assert_eq!(
            out.grant_roles,
            vec![("ops".to_owned(), "member".to_owned())]
        );
        assert_eq!(
            out.revoke_roles,
            vec![("eng".to_owned(), "member".to_owned())]
        );
        assert!(!out.suspend);
    }

    #[test]
    fn manual_grants_are_invisible_to_revocation_and_block_regrants() {
        // The claims want eng/member; the admin already granted it manually.
        // No grant row is written (the ON CONFLICT would keep the manual
        // source anyway, and the plan must not claim a change).
        let current = CurrentState {
            manual_roles: vec![("eng".to_owned(), "member".to_owned())],
            manual_groups: vec![("eng".to_owned(), "developers".to_owned())],
            manual_organizations: strings(&["eng"]),
            active: true,
            ..Default::default()
        };
        let desired = DesiredState {
            organizations: strings(&["eng"]),
            groups: vec![("eng".to_owned(), "developers".to_owned())],
            roles: vec![("eng".to_owned(), "member".to_owned())],
        };
        let out = plan(&current, &desired, true);
        assert!(
            out.is_noop(),
            "manual grants already satisfy the claims: {out:?}"
        );

        // And when claims drop, manual rows never appear on any removal.
        let out = plan(&current, &DesiredState::default(), true);
        assert!(
            out.is_noop(),
            "manual rows survive and are not synced: {out:?}"
        );
    }

    #[test]
    fn suspension_needs_enabled_flag_and_prior_synced_rows() {
        let current = CurrentState {
            synced_groups: vec![("eng".to_owned(), "developers".to_owned())],
            active: true,
            ..Default::default()
        };
        let empty = DesiredState::default();
        assert!(
            !plan(&current, &empty, false).suspend,
            "flag off keeps access"
        );
        assert!(
            plan(&current, &empty, true).suspend,
            "flag off→on deprovisions the leaver"
        );
        // Never before sync-owned anything…
        let fresh = CurrentState {
            manual_organizations: strings(&["default"]),
            active: true,
            ..Default::default()
        };
        assert!(!plan(&fresh, &empty, true).suspend);
        // …never while claims still bind something…
        let desired = DesiredState {
            organizations: strings(&["eng"]),
            ..Default::default()
        };
        assert!(!plan(&current, &desired, true).suspend);
        // …never a site owner…
        let owner = CurrentState {
            site_owner: true,
            ..current.clone()
        };
        assert!(!plan(&owner, &empty, true).suspend);
        // …never a non-active account (already suspended/dormant).
        let dormant = CurrentState {
            active: false,
            ..current.clone()
        };
        assert!(!plan(&dormant, &empty, true).suspend);
    }

    #[test]
    fn no_op_returns_default_plan() {
        let out = plan(&CurrentState::default(), &DesiredState::default(), true);
        assert!(out.is_noop());
    }
}
