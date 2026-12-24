//! Delegation policy for custom roles and role assignment.
//!
//! The RBAC evaluator remains the sole source of allow/deny precedence. This
//! module asks that evaluator whether the caller could exercise each grant
//! they are about to delegate. It does not introduce a second precedence
//! algorithm for ordinary concrete grants. Wildcard resource grants use a
//! conservative coverage proof over the same resolved grants, because there
//! is no finite list of resource ids to enumerate.
//!
//! There is no deployment-owner bypass on this path. A deployment owner's
//! authority is the resolved site wildcard grant, and every candidate grant
//! is evaluated through the resolved actor exactly like any other principal
//! — including the credential's intersection scope. A restricted credential
//! (read-only PAT, or a PAT pinned to concrete resource ids) therefore
//! cannot delegate beyond what the credential itself can exercise, while a
//! full-scope owner credential keeps its intended break-glass authority
//! through the engine.

use uuid::Uuid;

use crate::{
    ApiError, AppState,
    authn::{AuthContext, store::Role},
    authorization::{
        Action, Actor, Effect, Grant, Level, Resource, engine::evaluate, resolve::Authz,
    },
};

use super::model::{RoleGrant, RoleScope, StoredRole};

/// The caller's resolved authority, including the credential's intersection
/// scope. Loading through `Authz` reuses the normal role cache and its
/// organization-membership filtering.
pub(crate) struct Authority {
    actor: Actor,
    grants: Vec<Grant>,
}

impl Authority {
    pub(crate) async fn load(state: &AppState, auth: &AuthContext) -> Result<Self, ApiError> {
        let deployment_owner = auth.user.role == Role::Owner;
        let mut resolved = Authz::from_state(state)
            .resolve_user(auth.user.id, deployment_owner)
            .await
            .map_err(crate::authorization::resolve::ResolveError::into_api_error)?;
        // Delegation is stricter than the request funnel's scope handling
        // (`AuthContext::authorization_scope`, which is inert until a token
        // carries a resource allow-list): every delegation decision also
        // intersects the credential's *scope names*, so a `read`-scoped
        // owner PAT cannot delegate the owner site wildcard. This reuses
        // the service-account shape, where plain scope names always
        // constrain the engine; a `libredev:all` credential (a browser
        // session or a full-scope PAT) maps to `("*", "*")` and keeps the
        // full owner authority, preserving break-glass.
        resolved.actor.scope = Some(auth.token.service_account_authorization_scope());
        Ok(Self {
            actor: resolved.actor,
            grants: resolved.grants,
        })
    }

    /// Check every effective grant in `roles`. Site roles' org grants and
    /// organization roles' site grants are ignored by the normal resolver,
    /// so they are ignored here too rather than accidentally becoming a new
    /// authority path.
    pub(crate) fn ensure_roles(
        &self,
        roles: &[StoredRole],
        scope: RoleScope,
    ) -> Result<(), ApiError> {
        for role in roles {
            match scope {
                RoleScope::Organization(organization) => {
                    if role.organization_id != Some(organization) {
                        return Err(escalation());
                    }
                }
                RoleScope::Site => {
                    if role.organization_id.is_some() {
                        return Err(escalation());
                    }
                }
            }
            self.ensure_grants(&role.grants, scope)?;
        }
        Ok(())
    }

    /// Check a set of candidate grants before a custom role is written or a
    /// role is assigned. Every grant is evaluated through the resolved actor
    /// and the credential scope; nothing is waved through on identity alone.
    pub(crate) fn ensure_grants(
        &self,
        grants: &[RoleGrant],
        scope: RoleScope,
    ) -> Result<(), ApiError> {
        for grant in grants {
            self.ensure_grant(grant, scope)?;
        }
        Ok(())
    }

    /// Whether a role can be assigned by this caller. Used only to shape the
    /// catalog UI; mutation handlers call `ensure_roles` and remain authoritative.
    #[must_use]
    pub(crate) fn can_assign(&self, role: &StoredRole, scope: RoleScope) -> bool {
        self.ensure_roles(std::slice::from_ref(role), scope).is_ok()
    }

    fn ensure_grant(&self, grant: &RoleGrant, scope: RoleScope) -> Result<(), ApiError> {
        let level = grant.level.parse::<Level>().map_err(|_| escalation())?;
        if !level_is_relevant(level, scope) {
            return Ok(());
        }
        // A credential pinned to concrete resource ids can only exercise
        // those ids, but every delegation grant covers a resource *set* (one
        // type, or every type) with no concrete ids: neither wildcard nor
        // type-set grants can be proven inside the credential's resource
        // allow-list, so they all fail closed before the engine's role
        // authority is consulted.
        if self.credential_resources_pinned() {
            return Err(escalation());
        }
        // Both allow and deny statements are delegated security policy. A
        // grantor must be able to exercise the named permission; otherwise a
        // deny statement could be used to alter another role's effective
        // deny-overrides behavior without any corresponding authority.
        let _effect = grant.effect.parse::<Effect>().map_err(|_| escalation())?;
        let actions = if grant.action == "*" {
            Action::ALL.to_vec()
        } else {
            vec![grant.action.parse::<Action>().map_err(|_| escalation())?]
        };
        if grant.resource_type == "*" {
            for action in actions {
                if !self.wildcard_resource_is_safe(level, action, scope) {
                    return Err(escalation());
                }
            }
            return Ok(());
        }
        for action in actions {
            let resource = self.resource_for(&grant.resource_type, level, scope);
            if !self.allows(action, &resource, scope) {
                return Err(escalation());
            }
        }
        Ok(())
    }

    fn allows(&self, action: Action, resource: &Resource, scope: RoleScope) -> bool {
        let grants = self
            .grants
            .iter()
            .filter(|grant| grant_in_scope(grant, scope))
            .cloned()
            .collect::<Vec<_>>();
        evaluate(&self.actor, &grants, action, resource).is_allow()
    }

    /// Whether the credential intersects decisions against a concrete
    /// resource-id allow-list (`any_resource == false` with a non-empty id
    /// list, the shape `TokenRecord::authorization_scope` produces for
    /// allow-listed PATs).
    fn credential_resources_pinned(&self) -> bool {
        self.actor
            .scope
            .as_ref()
            .is_some_and(|scope| !scope.any_resource)
    }

    fn resource_for(&self, resource_type: &str, level: Level, scope: RoleScope) -> Resource {
        let mut resource = Resource::new(resource_type);
        resource = match scope {
            RoleScope::Organization(organization) => resource.in_org(organization),
            RoleScope::Site => resource.in_any_org(),
        };
        if matches!(level, Level::OrgMember | Level::User) {
            resource = resource.with_owner(self.actor.id);
        }
        resource
    }

    /// Prove that a grant with `resource_type = "*"` is safe to delegate.
    /// Find the highest level with a covering allow, then reject if any deny
    /// at that level or higher could fire for that action. Lower-level denies
    /// cannot override the covering allow, exactly as in the engine.
    fn wildcard_resource_is_safe(
        &self,
        requested_level: Level,
        action: Action,
        scope: RoleScope,
    ) -> bool {
        // A site grant needs site-wide authority, an organization grant needs
        // organization-wide authority (in any organization, which a
        // caller-level site wildcard provides), and owner-scoped grants cannot
        // be promoted to either by a wildcard resource statement.
        let minimum_level = match requested_level {
            Level::Site => Level::Site,
            Level::Org => Level::Org,
            Level::OrgMember | Level::User => Level::User,
        };
        let mut covering_level = None;
        // Ascending order makes the last covering level the highest one.
        // Caller-side levels are filtered by `grant_in_scope` (the grant must
        // be able to vote in this delegation scope), not by the candidate's
        // own relevance: an organization-wide wildcard is covered by a
        // site-level wildcard allow exactly as the engine would let it.
        for level in [Level::User, Level::OrgMember, Level::Org, Level::Site] {
            if level_rank(level) < level_rank(minimum_level) {
                continue;
            }
            let covered = self.grants.iter().any(|grant| {
                grant_in_scope(grant, scope)
                    && grant.level == level
                    && grant.effect == Effect::Allow
                    && grant.resource_type == "*"
                    && action_matches(&grant.action, action)
                    && self.single_grant_allows(grant, action, scope)
            });
            if covered {
                covering_level = Some(level);
            }
        }
        let Some(covering_level) = covering_level else {
            return false;
        };
        for grant in &self.grants {
            if grant.effect != Effect::Deny
                || !grant_in_scope(grant, scope)
                || level_rank(grant.level) < level_rank(covering_level)
                || !action_matches(&grant.action, action)
            {
                continue;
            }
            if self.single_grant_denies(grant, action, scope) {
                return false;
            }
        }
        true
    }

    fn single_grant_allows(&self, grant: &Grant, action: Action, scope: RoleScope) -> bool {
        if !grant_in_scope(grant, scope) {
            return false;
        }
        let resource = self.resource_for("*", grant.level, scope);
        evaluate(&self.actor, std::slice::from_ref(grant), action, &resource).is_allow()
    }

    fn single_grant_denies(&self, grant: &Grant, action: Action, scope: RoleScope) -> bool {
        if !grant_in_scope(grant, scope) {
            return false;
        }
        // Evaluate with the deny's own concrete resource when it has one. A
        // concrete deny at a higher level is enough to make a wildcard grant
        // unsafe for that resource, even though it is not a wildcard itself.
        let resource_type = if grant.resource_type == "*" {
            "*"
        } else {
            grant.resource_type.as_str()
        };
        let resource = self.resource_for(resource_type, grant.level, scope);
        matches!(
            evaluate(&self.actor, std::slice::from_ref(grant), action, &resource),
            crate::authorization::Decision::Deny(_)
        )
    }
}

fn level_is_relevant(level: Level, scope: RoleScope) -> bool {
    match scope {
        RoleScope::Organization(_) => level != Level::Site,
        RoleScope::Site => level != Level::Org,
    }
}

/// Whether one of the caller's effective grants can vote for a delegation
/// against `scope`. This mirrors the engine's firing rules, not the
/// candidate role's shape: a caller's site-level grant votes inside every
/// organization (and therefore covers an organization-scope delegation),
/// while organization-bound grants never vote site-wide.
fn grant_in_scope(grant: &Grant, scope: RoleScope) -> bool {
    match scope {
        RoleScope::Organization(organization) => match grant.level {
            // The engine's Site level fires for any resource, including rows
            // inside an organization, so it covers org-scope delegation.
            Level::Site => true,
            Level::Org => grant.org == Some(organization),
            Level::OrgMember | Level::User => {
                grant.org.is_none_or(|grant_org| grant_org == organization)
            }
        },
        RoleScope::Site => match grant.level {
            Level::Site => true,
            Level::Org => false,
            // Organization-scoped owner grants must not become site-wide
            // authority when a site role is being delegated.
            Level::OrgMember | Level::User => grant.org.is_none(),
        },
    }
}

fn level_rank(level: Level) -> u8 {
    match level {
        Level::User => 0,
        Level::OrgMember => 1,
        Level::Org => 2,
        Level::Site => 3,
    }
}

fn action_matches(stored: &str, action: Action) -> bool {
    stored == "*" || stored == action.as_str()
}

fn escalation() -> ApiError {
    ApiError::from(libredev_common::Error::forbidden(
        "You cannot grant permissions beyond your own authority.",
    ))
}

/// Load a role scope's organization id for callers which need to include it
/// in an audit or validation message without exposing another organization.
#[allow(dead_code)]
pub(crate) fn scope_organization(scope: RoleScope) -> Option<Uuid> {
    match scope {
        RoleScope::Organization(organization) => Some(organization),
        RoleScope::Site => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::authorization::model::{Actor, Grant, Scope};

    fn authority(grants: Vec<Grant>) -> Authority {
        Authority {
            actor: Actor::user(Uuid::new_v4()),
            grants,
        }
    }

    fn authority_with_scope(actor_id: Uuid, grants: Vec<Grant>, scope: Scope) -> Authority {
        Authority {
            actor: Actor {
                scope: Some(scope),
                ..Actor::user(actor_id)
            },
            grants,
        }
    }

    /// The shape `TokenRecord::service_account_authorization_scope` produces:
    /// pinned ids when the credential carries an allow-list, name-only
    /// intersection otherwise.
    fn pat_scope(allow: &[(&str, &str)], resources: Vec<Uuid>) -> Scope {
        let any_resource = resources.is_empty();
        Scope {
            name: "pat-test".to_owned(),
            allow: allow
                .iter()
                .map(|(kind, action)| ((*kind).to_owned(), (*action).to_owned()))
                .collect(),
            resources,
            any_resource,
        }
    }

    fn owner_site_wildcard() -> Vec<Grant> {
        vec![Grant::allow(Level::Site, "*", "*", None)]
    }

    fn grant(
        level: Level,
        effect: Effect,
        resource: &str,
        action: &str,
        org: Option<Uuid>,
    ) -> Grant {
        Grant {
            level,
            effect,
            resource_type: resource.to_owned(),
            action: action.to_owned(),
            org,
        }
    }

    fn wire(level: Level, effect: Effect, resource: &str, action: &str) -> RoleGrant {
        RoleGrant {
            level: level.as_str().to_owned(),
            effect: match effect {
                Effect::Allow => "allow",
                Effect::Deny => "deny",
            }
            .to_owned(),
            resource_type: resource.to_owned(),
            action: action.to_owned(),
        }
    }

    #[test]
    fn concrete_delegation_uses_the_normal_deny_precedence() {
        let org = Uuid::new_v4();
        let mut actor = Actor::user(Uuid::new_v4());
        actor.memberships.push(org);
        let authority = Authority {
            actor: actor.clone(),
            grants: vec![
                grant(Level::Org, Effect::Allow, "template", "read", Some(org)),
                grant(Level::Org, Effect::Deny, "template", "read", Some(org)),
            ],
        };
        assert!(
            authority
                .ensure_grants(
                    &[wire(Level::Org, Effect::Allow, "template", "read")],
                    RoleScope::Organization(org)
                )
                .is_err()
        );
        let allowed = Authority {
            actor,
            grants: vec![grant(
                Level::Org,
                Effect::Allow,
                "template",
                "read",
                Some(org),
            )],
        };
        assert!(
            allowed
                .ensure_grants(
                    &[wire(Level::Org, Effect::Allow, "template", "read")],
                    RoleScope::Organization(org)
                )
                .is_ok()
        );
    }

    #[test]
    fn wildcard_resource_requires_covering_allow_and_no_higher_deny() {
        let org = Uuid::new_v4();
        let mut actor = Actor::user(Uuid::new_v4());
        actor.memberships.push(org);
        let broad = Authority {
            actor: actor.clone(),
            grants: vec![grant(Level::Org, Effect::Allow, "*", "*", Some(org))],
        };
        assert!(
            broad
                .ensure_grants(
                    &[wire(Level::Org, Effect::Allow, "*", "read")],
                    RoleScope::Organization(org)
                )
                .is_ok()
        );
        let denied = Authority {
            actor,
            grants: vec![
                grant(Level::Org, Effect::Allow, "*", "*", Some(org)),
                grant(Level::Org, Effect::Deny, "template", "read", Some(org)),
            ],
        };
        assert!(
            denied
                .ensure_grants(
                    &[wire(Level::Org, Effect::Allow, "*", "read")],
                    RoleScope::Organization(org)
                )
                .is_err()
        );
    }

    #[test]
    fn owner_wildcards_cannot_be_promoted_to_org_or_site_wildcards() {
        let org = Uuid::new_v4();
        let mut actor = Actor::user(Uuid::new_v4());
        actor.memberships.push(org);
        let owner_only = Authority {
            actor: actor.clone(),
            grants: vec![grant(Level::User, Effect::Allow, "*", "*", None)],
        };
        assert!(
            owner_only
                .ensure_grants(
                    &[wire(Level::Org, Effect::Allow, "*", "read")],
                    RoleScope::Organization(org)
                )
                .is_err()
        );
        let org_scoped_owner = Authority {
            actor,
            grants: vec![grant(Level::User, Effect::Allow, "*", "*", Some(org))],
        };
        assert!(
            org_scoped_owner
                .ensure_grants(
                    &[wire(Level::Site, Effect::Allow, "*", "read")],
                    RoleScope::Site
                )
                .is_err()
        );
    }

    #[test]
    fn site_and_org_levels_do_not_cross_scope_boundaries() {
        let org = Uuid::new_v4();
        let authority = authority(vec![grant(Level::Site, Effect::Allow, "*", "*", None)]);
        assert!(
            authority
                .ensure_grants(
                    &[wire(Level::Org, Effect::Allow, "template", "read")],
                    RoleScope::Site
                )
                .is_ok()
        );
        assert!(
            authority
                .ensure_grants(
                    &[wire(Level::Site, Effect::Allow, "template", "read")],
                    RoleScope::Organization(org)
                )
                .is_ok()
        );
    }

    #[test]
    fn site_wildcard_covers_org_scoped_delegation_like_the_engine() {
        // The owner's resolved site wildcard must keep covering org-scope
        // delegation now that the identity bypass is gone: the engine lets a
        // site-level allow vote on rows inside any organization.
        let org_a = Uuid::new_v4();
        let org_b = Uuid::new_v4();
        let authority = authority(owner_site_wildcard());
        assert!(
            authority
                .ensure_grants(
                    &[wire(Level::Org, Effect::Allow, "template", "update")],
                    RoleScope::Organization(org_a)
                )
                .is_ok()
        );
        assert!(
            authority
                .ensure_grants(
                    &[wire(Level::Org, Effect::Allow, "*", "*")],
                    RoleScope::Organization(org_b)
                )
                .is_ok()
        );
    }

    #[test]
    fn read_only_credential_scope_intersects_owner_wildcards() {
        // A `read`-scoped credential holding the owner site wildcard can
        // still delegate read grants (within its own authority) but never a
        // mutation, and never a wildcard whose action set includes mutations.
        let owner = Uuid::new_v4();
        let read_only = authority_with_scope(
            owner,
            owner_site_wildcard(),
            pat_scope(&[("*", "read")], Vec::new()),
        );
        assert!(
            read_only
                .ensure_grants(
                    &[wire(Level::Site, Effect::Allow, "*", "*")],
                    RoleScope::Site
                )
                .is_err()
        );
        assert!(
            read_only
                .ensure_grants(
                    &[wire(Level::Site, Effect::Allow, "template", "update")],
                    RoleScope::Site
                )
                .is_err()
        );
        assert!(
            read_only
                .ensure_grants(
                    &[wire(Level::Site, Effect::Allow, "template", "read")],
                    RoleScope::Site
                )
                .is_ok()
        );
    }

    #[test]
    fn read_only_credential_scope_intersects_org_grants() {
        let org = Uuid::new_v4();
        let mut actor = Actor::user(Uuid::new_v4());
        actor.memberships.push(org);
        actor.scope = Some(pat_scope(&[("*", "read")], Vec::new()));
        let read_only = Authority {
            actor,
            grants: vec![grant(Level::Org, Effect::Allow, "*", "*", Some(org))],
        };
        assert!(
            read_only
                .ensure_grants(
                    &[wire(Level::Org, Effect::Allow, "template", "update")],
                    RoleScope::Organization(org)
                )
                .is_err()
        );
        assert!(
            read_only
                .ensure_grants(
                    &[wire(Level::Org, Effect::Allow, "template", "read")],
                    RoleScope::Organization(org)
                )
                .is_ok()
        );
    }

    #[test]
    fn full_scope_credential_delegates_like_the_engine() {
        // The break-glass regression: a `libredev:all`-shaped credential
        // (no pinned ids) keeps the owner's full delegation authority.
        let owner = Uuid::new_v4();
        let org = Uuid::new_v4();
        let full = authority_with_scope(
            owner,
            owner_site_wildcard(),
            pat_scope(&[("*", "*")], Vec::new()),
        );
        assert!(
            full.ensure_grants(
                &[wire(Level::Site, Effect::Allow, "*", "*")],
                RoleScope::Site
            )
            .is_ok()
        );
        assert!(
            full.ensure_grants(
                &[wire(Level::Org, Effect::Allow, "template", "delete")],
                RoleScope::Organization(org)
            )
            .is_ok()
        );
    }

    #[test]
    fn pinned_credential_fails_closed_on_wildcard_and_type_set_grants() {
        // An allow-listed credential with full action names still cannot
        // delegate: role grants cover resource sets, which are unprovable
        // inside a concrete resource-id allow-list, so everything (not just
        // wildcards) fails closed. Only writing nothing delegates nothing.
        let owner = Uuid::new_v4();
        let org = Uuid::new_v4();
        let pinned = authority_with_scope(
            owner,
            owner_site_wildcard(),
            pat_scope(&[("*", "*")], vec![Uuid::new_v4()]),
        );
        assert!(
            pinned
                .ensure_grants(
                    &[wire(Level::Site, Effect::Allow, "*", "*")],
                    RoleScope::Site
                )
                .is_err()
        );
        assert!(
            pinned
                .ensure_grants(
                    &[wire(Level::Org, Effect::Allow, "template", "read")],
                    RoleScope::Organization(org)
                )
                .is_err()
        );
        assert!(
            pinned
                .ensure_grants(&[], RoleScope::Organization(org))
                .is_ok()
        );
    }

    #[test]
    fn foreign_org_grants_cannot_cover_org_scoped_delegation() {
        let org_a = Uuid::new_v4();
        let org_b = Uuid::new_v4();
        let mut actor = Actor::user(Uuid::new_v4());
        actor.memberships.push(org_a);
        let authority = Authority {
            actor,
            grants: vec![grant(Level::Org, Effect::Allow, "*", "*", Some(org_a))],
        };
        assert!(
            authority
                .ensure_grants(
                    &[wire(Level::Org, Effect::Allow, "template", "read")],
                    RoleScope::Organization(org_b)
                )
                .is_err()
        );
        assert!(
            authority
                .ensure_grants(
                    &[wire(Level::Org, Effect::Allow, "*", "read")],
                    RoleScope::Organization(org_b)
                )
                .is_err()
        );
        assert!(
            authority
                .ensure_grants(
                    &[wire(Level::Org, Effect::Allow, "*", "read")],
                    RoleScope::Organization(org_a)
                )
                .is_ok()
        );
    }
}
