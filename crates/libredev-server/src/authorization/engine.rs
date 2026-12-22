//! The native decision engine (spec 03: no embedded OPA).
//!
//! Semantics, restated from spec 03 "Permission model":
//!
//! - Levels vote in precedence order: Site, then Org, then `OrgMember`, then
//!   User. The highest level that votes decides. Within one level, any Deny
//!   beats any Allow, and Allow beats abstention.
//! - Org-level grants only vote for organizations the actor is a member of
//!   (the known-org asymmetry); a deny at a level never resurrects a lower
//!   level's vote, and a higher level's vote is never overridden downward.
//! - OrgMember-level grants fire only for resources the actor owns (and, for
//!   org-scoped grants, in that org); User-level grants fire only for owned
//!   resources. ACL entries behave like an OrgMember-level Allow.
//! - The final Allow is intersected with the actor's token scope when one is
//!   attached. Absence of a decision is unauthorized (deny by default).

use crate::authorization::model::{Action, Actor, ActorKind, Effect, Grant, Level, Resource};

/// Coarse, non-leaking denial classification. `detail` carries the level and
/// missing grant for structured logs only; wire responses use [`DenialReason::code`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DenialReason {
    pub kind: DenialKind,
    pub detail: String,
}

/// Why a check failed. Kept intentionally coarse so the `authorization/check`
/// endpoint can answer without leaking which resources exist or which role
/// config refused (spec 03: details stay in logs).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DenialKind {
    /// No level produced an Allow.
    NoGrant,
    /// The deciding level contained a Deny grant.
    ExplicitDeny,
    /// Roles allowed but the actor's token scope did not.
    ScopeDenied,
}

impl DenialReason {
    #[must_use]
    pub fn no_grant(detail: impl Into<String>) -> Self {
        Self {
            kind: DenialKind::NoGrant,
            detail: detail.into(),
        }
    }

    #[must_use]
    pub fn explicit_deny(detail: impl Into<String>) -> Self {
        Self {
            kind: DenialKind::ExplicitDeny,
            detail: detail.into(),
        }
    }

    #[must_use]
    pub fn scope_denied(detail: impl Into<String>) -> Self {
        Self {
            kind: DenialKind::ScopeDenied,
            detail: detail.into(),
        }
    }

    /// Stable machine-readable code for the `authorization/check` response.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self.kind {
            DenialKind::NoGrant => "not_permitted",
            DenialKind::ExplicitDeny => "explicit_deny",
            DenialKind::ScopeDenied => "scope_denied",
        }
    }
}

/// The evaluator's output. Default state is Deny: an absent decision is
/// unauthorized (spec 03).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Decision {
    Allow,
    Deny(DenialReason),
}

impl Decision {
    #[must_use]
    pub fn is_allow(&self) -> bool {
        matches!(self, Self::Allow)
    }

    #[must_use]
    pub fn is_deny(&self) -> bool {
        !self.is_allow()
    }

    /// Wire reason code: `"granted"` for Allow, otherwise the denial code.
    #[must_use]
    pub fn reason_code(&self) -> &'static str {
        match self {
            Self::Allow => "granted",
            Self::Deny(reason) => reason.code(),
        }
    }
}

/// Evaluate one decision. Pure: no I/O, fully deterministic, safe to call
/// from request handlers, background jobs, and property tests.
#[must_use]
pub fn evaluate(actor: &Actor, grants: &[Grant], action: Action, resource: &Resource) -> Decision {
    for level in [Level::Site, Level::Org, Level::OrgMember, Level::User] {
        let mut allow = false;
        let mut deny = false;
        for grant in grants.iter().filter(|grant| grant.level == level) {
            if !grant.matches(action, &resource.resource_type)
                || !level_fires(actor, grant, level, resource)
            {
                continue;
            }
            match grant.effect {
                Effect::Allow => allow = true,
                Effect::Deny => deny = true,
            }
        }
        if level == Level::OrgMember && acl_fires(actor, action, resource) {
            allow = true;
        }
        if deny {
            return Decision::Deny(DenialReason::explicit_deny(format!(
                "{level:?}-level deny for {action} on {}",
                resource.resource_type
            )));
        }
        if allow {
            return intersect_scope(actor, action, resource);
        }
    }
    Decision::Deny(DenialReason::no_grant(format!(
        "no grant for {action} on {} at any level",
        resource.resource_type
    )))
}

/// Whether a grant at `level` is in scope for this actor/resource pair.
fn level_fires(actor: &Actor, grant: &Grant, level: Level, resource: &Resource) -> bool {
    match level {
        Level::Site => true,
        Level::Org => match actor.kind {
            // System actors hold scope-free org grants that fire everywhere
            // (they are constructed only inside the control plane).
            ActorKind::System => grant.org.is_none(),
            ActorKind::User => match (grant.org, resource.organization) {
                (Some(grant_org), Some(resource_org)) => {
                    grant_org == resource_org && actor.is_member_of(grant_org)
                }
                (Some(grant_org), None) => resource.any_org && actor.is_member_of(grant_org),
                (None, _) => false,
            },
        },
        Level::OrgMember | Level::User => match actor.kind {
            ActorKind::System => false,
            ActorKind::User => {
                resource.owner == Some(actor.id)
                    && grant.org.is_none_or(|org| {
                        resource
                            .organization
                            .is_none_or(|organization| org == organization)
                    })
            }
        },
    }
}

/// ACL shares vote as an OrgMember-level Allow for the named principals.
/// Cross-organization sharing is impossible: when the resource sits in an
/// org, the shared principal must be a member of it.
fn acl_fires(actor: &Actor, action: Action, resource: &Resource) -> bool {
    if resource.acl.is_empty() || actor.kind == ActorKind::System {
        return false;
    }
    if resource
        .organization
        .is_some_and(|org| !actor.is_member_of(org))
    {
        return false;
    }
    resource.acl.permits(actor.id, &actor.groups, action)
}

fn intersect_scope(actor: &Actor, action: Action, resource: &Resource) -> Decision {
    if let Some(scope) = &actor.scope
        && !scope.permits(&resource.resource_type, action, resource.id)
    {
        return Decision::Deny(DenialReason::scope_denied(format!(
            "role grant for {action} on {} outside token scope {}",
            resource.resource_type, scope.name
        )));
    }
    Decision::Allow
}

#[cfg(test)]
mod tests {
    use uuid::Uuid;

    use super::*;
    use crate::authorization::model::{Acl, Scope, resources};

    fn user_actor(id: Uuid) -> Actor {
        Actor::user(id)
    }

    fn owned_workspace(owner: Uuid, org: Uuid) -> Resource {
        Resource::new(resources::WORKSPACE)
            .with_id(Uuid::new_v4())
            .with_owner(owner)
            .in_org(org)
    }

    #[test]
    fn user_level_grant_only_fires_for_owned_resources() {
        let owner = Uuid::new_v4();
        let stranger = Uuid::new_v4();
        let org = Uuid::new_v4();
        let grants = vec![Grant::allow(Level::User, "*", "*", None)];
        let workspace = owned_workspace(owner, org);
        assert!(evaluate(&user_actor(owner), &grants, Action::Read, &workspace).is_allow());
        assert!(evaluate(&user_actor(stranger), &grants, Action::Read, &workspace).is_deny());
    }

    #[test]
    fn deny_at_org_level_beats_lower_allow_and_site_allow_wins_over_it() {
        let owner = Uuid::new_v4();
        let org = Uuid::new_v4();
        let mut actor = user_actor(owner);
        actor.memberships.push(org);
        let workspace = owned_workspace(owner, org);
        let mut grants = vec![Grant::allow(
            Level::User,
            resources::WORKSPACE,
            "create",
            None,
        )];
        grants.push(Grant {
            level: Level::Org,
            effect: Effect::Deny,
            resource_type: resources::WORKSPACE.into(),
            action: "create".into(),
            org: Some(org),
        });
        let denied = evaluate(&actor, &grants, Action::Create, &workspace);
        assert!(denied.is_deny());
        assert_eq!(denied.reason_code(), "explicit_deny");
        grants.push(Grant::allow(Level::Site, "*", "*", None));
        assert!(evaluate(&actor, &grants, Action::Create, &workspace).is_allow());
    }

    #[test]
    fn org_grant_needs_membership_and_matching_org() {
        let member_org = Uuid::new_v4();
        let other_org = Uuid::new_v4();
        let grants = vec![Grant::allow(Level::Org, "*", "*", Some(member_org))];
        let mut actor = user_actor(Uuid::new_v4());
        actor.memberships.push(member_org);
        let inside = owned_workspace(Uuid::new_v4(), member_org);
        let outside = owned_workspace(Uuid::new_v4(), other_org);
        assert!(evaluate(&actor, &grants, Action::Read, &inside).is_allow());
        assert!(evaluate(&actor, &grants, Action::Read, &outside).is_deny());
        // Same org, but the membership row disappeared: the org rule cannot
        // vote (known-org asymmetry).
        actor.memberships.clear();
        assert!(evaluate(&actor, &grants, Action::Read, &inside).is_deny());
    }

    #[test]
    fn acl_entry_votes_as_org_member_allow_within_org() {
        let stranger = Uuid::new_v4();
        let org = Uuid::new_v4();
        let mut actor = user_actor(stranger);
        actor.memberships.push(org);
        let workspace = owned_workspace(Uuid::new_v4(), org).with_acl(Acl {
            users: std::collections::BTreeMap::from([(stranger, vec!["read".to_owned()])]),
            groups: std::collections::BTreeMap::new(),
        });
        assert!(evaluate(&actor, &[], Action::Read, &workspace).is_allow());
        assert!(evaluate(&actor, &[], Action::Update, &workspace).is_deny());
    }

    #[test]
    fn scope_intersects_role_allow() {
        let owner = Uuid::new_v4();
        let org = Uuid::new_v4();
        let workspace = owned_workspace(owner, org);
        let grants = vec![Grant::allow(Level::Site, "*", "*", None)];
        let mut actor = user_actor(owner);
        actor.scope = Some(Scope {
            name: "read-only".to_owned(),
            allow: vec![(resources::WORKSPACE.into(), "read".into())],
            resources: vec![workspace.id.expect("id")],
            any_resource: false,
        });
        assert!(evaluate(&actor, &grants, Action::Read, &workspace).is_allow());
        let denied = evaluate(&actor, &grants, Action::Delete, &workspace);
        assert_eq!(denied.reason_code(), "scope_denied");
    }
}
