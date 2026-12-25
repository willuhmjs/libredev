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
//!   attached. The scope's id side answers against [`Resource::scope_address`]
//!   (row id, else pinned organization, else the pure type-set question), so
//!   a resource-id allow-list constrains wildcard and type-set grants
//!   instead of ignoring them. Absence of a decision is unauthorized (deny
//!   by default).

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
        && !scope.permits(&resource.resource_type, action, resource.scope_address())
    {
        // The address is the row id when the handler attached one, else the
        // pinned organization (a listed org is the pinning model's
        // organization-wide grant), else the pure type-set question, which
        // only an unpinned scope answers. A handler that evaluates a
        // concrete row through an ORGANIZATION-level resource asks the
        // organization question: a row-pinned credential must address the
        // row itself (attach `with_id`), mirroring the workspace and
        // connection surfaces.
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
    fn allowlist_addresses_rows_orgs_and_type_sets_exactly() {
        let owner = Uuid::new_v4();
        let org = Uuid::new_v4();
        let stranger_org = Uuid::new_v4();
        let grants = vec![
            Grant::allow(Level::Org, "*", "*", Some(org)),
            // Stranger-org grant too, so denials there answer the scope
            // question, not RBAC.
            Grant::allow(Level::Org, "*", "*", Some(stranger_org)),
        ];
        let row = Uuid::new_v4();
        let mut actor = user_actor(owner);
        actor.memberships.push(org);
        actor.memberships.push(stranger_org);
        let inside = Resource::new(resources::WORKSPACE)
            .with_id(row)
            .with_owner(owner)
            .in_org(org);
        let org_level = Resource::new(resources::WORKSPACE).in_org(org);
        let outside = Resource::new(resources::WORKSPACE)
            .with_id(Uuid::new_v4())
            .with_owner(owner)
            .in_org(stranger_org);
        // Organization-pinned credential: the pinning model's
        // organization-wide grant answers organization-addressed checks
        // (collection checks inside the org), never a specific foreign row
        // id, and nothing outside the listed org.
        actor.scope = Some(Scope {
            name: "org-pinned".to_owned(),
            allow: vec![(resources::WORKSPACE.into(), "read".into())],
            resources: vec![org],
            any_resource: false,
        });
        assert!(evaluate(&actor, &grants, Action::Read, &org_level).is_allow());
        assert_eq!(
            evaluate(&actor, &grants, Action::Read, &inside).reason_code(),
            "scope_denied"
        );
        assert_eq!(
            evaluate(&actor, &grants, Action::Read, &outside).reason_code(),
            "scope_denied"
        );
        // Row-pinned credential: only the addressed row passes; an
        // organization-addressed check is a different question and fails
        // closed (a handler checking a concrete row must attach `with_id`).
        actor.scope = Some(Scope {
            name: "row-pinned".to_owned(),
            allow: vec![(resources::WORKSPACE.into(), "read".into())],
            resources: vec![row],
            any_resource: false,
        });
        assert!(evaluate(&actor, &grants, Action::Read, &inside).is_allow());
        assert_eq!(
            evaluate(&actor, &grants, Action::Read, &org_level).reason_code(),
            "scope_denied"
        );
        // Unpinned wildcard scope: every address of a permitted pair.
        actor.scope = Some(Scope {
            name: "unpinned".to_owned(),
            allow: vec![(resources::WORKSPACE.into(), "*".into())],
            resources: Vec::new(),
            any_resource: true,
        });
        assert!(evaluate(&actor, &grants, Action::Read, &inside).is_allow());
        assert!(evaluate(&actor, &grants, Action::Read, &org_level).is_allow());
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

    #[test]
    fn idpsync_settings_owner_admin_and_member_boundaries() {
        let organization = Uuid::new_v4();
        let other_organization = Uuid::new_v4();
        let deployment = Resource::new(resources::IDPSYNC_SETTINGS);
        let org_settings = Resource::new(resources::IDPSYNC_SETTINGS).in_org(organization);
        let other_settings =
            Resource::new(resources::IDPSYNC_SETTINGS).in_org(other_organization);

        let owner = user_actor(Uuid::new_v4());
        let owner_grants = vec![Grant::allow(Level::Site, "*", "*", None)];
        for action in [Action::Read, Action::Update] {
            assert!(
                evaluate(&owner, &owner_grants, action, &deployment).is_allow(),
                "deployment owner must retain site-wide {action}"
            );
            assert!(evaluate(&owner, &owner_grants, action, &org_settings).is_allow());
            assert!(evaluate(&owner, &owner_grants, action, &other_settings).is_allow());
        }

        let mut admin = user_actor(Uuid::new_v4());
        admin.memberships.push(organization);
        let admin_grants = vec![
            Grant::allow(
                Level::Org,
                resources::IDPSYNC_SETTINGS,
                "read",
                Some(organization),
            ),
            Grant::allow(
                Level::Org,
                resources::IDPSYNC_SETTINGS,
                "update",
                Some(organization),
            ),
        ];
        for action in [Action::Read, Action::Update] {
            assert!(
                evaluate(&admin, &admin_grants, action, &org_settings).is_allow(),
                "an explicit organization-admin grant allows {action} in its org"
            );
            assert!(
                evaluate(&admin, &admin_grants, action, &deployment).is_deny(),
                "organization authority must not open deployment settings"
            );
            assert!(
                evaluate(&admin, &admin_grants, action, &other_settings).is_deny(),
                "organization authority must not cross organization boundaries"
            );
        }

        let mut member = user_actor(Uuid::new_v4());
        member.memberships.push(organization);
        for action in [Action::Read, Action::Update] {
            assert!(evaluate(&member, &[], action, &deployment).is_deny());
            assert!(evaluate(&member, &[], action, &org_settings).is_deny());
        }
    }

    #[test]
    fn idpsync_settings_pat_scope_intersects_role_allow_exactly() {
        let organization = Uuid::new_v4();
        let deployment = Resource::new(resources::IDPSYNC_SETTINGS);
        let org_settings = Resource::new(resources::IDPSYNC_SETTINGS).in_org(organization);
        let assignment = Resource::new(resources::ASSIGN_ORG_ROLE).in_org(organization);
        let grants = vec![Grant::allow(Level::Site, "*", "*", None)];
        let mut actor = user_actor(Uuid::new_v4());

        actor.scope = Some(Scope {
            name: "idpsync-read".to_owned(),
            allow: vec![(resources::IDPSYNC_SETTINGS.to_owned(), "read".to_owned())],
            resources: Vec::new(),
            any_resource: true,
        });
        assert!(evaluate(&actor, &grants, Action::Read, &deployment).is_allow());
        assert!(evaluate(&actor, &grants, Action::Read, &org_settings).is_allow());
        assert_eq!(
            evaluate(&actor, &grants, Action::Update, &deployment).reason_code(),
            "scope_denied"
        );
        assert_eq!(
            evaluate(&actor, &grants, Action::Update, &assignment).reason_code(),
            "scope_denied"
        );

        actor.scope = Some(Scope {
            name: "idpsync-update".to_owned(),
            allow: vec![(
                resources::IDPSYNC_SETTINGS.to_owned(),
                "update".to_owned(),
            )],
            resources: Vec::new(),
            any_resource: true,
        });
        assert!(evaluate(&actor, &grants, Action::Update, &org_settings).is_allow());
        assert_eq!(
            evaluate(&actor, &grants, Action::Read, &org_settings).reason_code(),
            "scope_denied"
        );
        assert_eq!(
            evaluate(&actor, &grants, Action::Update, &assignment).reason_code(),
            "scope_denied",
            "settings update alone must not satisfy the delegation guard"
        );

        actor.scope = Some(Scope {
            name: "idpsync-update-with-delegation".to_owned(),
            allow: vec![
                (
                    resources::IDPSYNC_SETTINGS.to_owned(),
                    "update".to_owned(),
                ),
                ("*".to_owned(), "update".to_owned()),
            ],
            resources: Vec::new(),
            any_resource: true,
        });
        assert!(evaluate(&actor, &grants, Action::Update, &org_settings).is_allow());
        assert!(evaluate(&actor, &grants, Action::Update, &assignment).is_allow());
        assert_eq!(
            evaluate(&actor, &grants, Action::Read, &org_settings).reason_code(),
            "scope_denied"
        );
    }

    #[test]
    fn idpsync_role_mapping_delegation_groundwork_checks_every_change() {
        let organization = Uuid::new_v4();
        let other_organization = Uuid::new_v4();
        let settings = Resource::new(resources::IDPSYNC_SETTINGS).in_org(organization);
        let assignment = Resource::new(resources::ASSIGN_ORG_ROLE).in_org(organization);
        let other_assignment =
            Resource::new(resources::ASSIGN_ORG_ROLE).in_org(other_organization);
        let mut actor = user_actor(Uuid::new_v4());
        actor.memberships.push(organization);
        let mut grants = vec![Grant::allow(
            Level::Org,
            resources::IDPSYNC_SETTINGS,
            "update",
            Some(organization),
        )];

        // Settings authority alone is insufficient. The later handler runs
        // this second check for every added and removed role-mapping row.
        for _changed_row in ["add", "remove"] {
            assert!(evaluate(&actor, &grants, Action::Update, &settings).is_allow());
            assert_eq!(
                evaluate(&actor, &grants, Action::Update, &assignment).reason_code(),
                "not_permitted"
            );
        }

        grants.push(Grant::allow(
            Level::Org,
            resources::ASSIGN_ORG_ROLE,
            "update",
            Some(organization),
        ));
        actor.scope = Some(Scope {
            name: "settings-only".to_owned(),
            allow: vec![(
                resources::IDPSYNC_SETTINGS.to_owned(),
                "update".to_owned(),
            )],
            resources: Vec::new(),
            any_resource: true,
        });
        for _changed_row in ["add", "remove"] {
            assert!(evaluate(&actor, &grants, Action::Update, &settings).is_allow());
            assert_eq!(
                evaluate(&actor, &grants, Action::Update, &assignment).reason_code(),
                "scope_denied"
            );
        }

        actor.scope = Some(Scope {
            name: "settings-and-delegation".to_owned(),
            allow: vec![
                (
                    resources::IDPSYNC_SETTINGS.to_owned(),
                    "update".to_owned(),
                ),
                ("*".to_owned(), "update".to_owned()),
            ],
            resources: Vec::new(),
            any_resource: true,
        });
        for _changed_row in ["add", "remove"] {
            assert!(evaluate(&actor, &grants, Action::Update, &settings).is_allow());
            assert!(evaluate(&actor, &grants, Action::Update, &assignment).is_allow());
        }
        assert!(
            evaluate(&actor, &grants, Action::Update, &other_assignment).is_deny(),
            "the delegation check is bound to the path organization"
        );
    }

    fn self_service_actor() -> Actor {
        let mut actor = Actor::user(Uuid::new_v4());
        actor.memberships.push(Uuid::new_v4());
        actor
    }

    fn personal_scope(allow: &[(&str, &str)], resources: Vec<Uuid>) -> Scope {
        let any_resource = resources.is_empty();
        Scope {
            name: "pat".to_owned(),
            allow: allow
                .iter()
                .map(|(kind, action)| ((*kind).to_owned(), (*action).to_owned()))
                .collect(),
            resources,
            any_resource,
        }
    }

    #[test]
    fn personal_floor_allows_the_owner_and_only_the_owner() {
        use super::super::resolve::{PERSONAL_SELF_SERVICE_RESOURCES, personal_self_service_floor};
        let floor = personal_self_service_floor();
        let actor = self_service_actor();
        let other = Uuid::new_v4();
        for resource_type in PERSONAL_SELF_SERVICE_RESOURCES.iter().copied() {
            for action in [Action::ReadPersonal, Action::UpdatePersonal] {
                // An ordinary member (no seeded role grants at all) reaches
                // their own personal row through the floor...
                let own = Resource::new(resource_type).with_owner(actor.id);
                assert!(
                    evaluate(&actor, &floor, action, &own).is_allow(),
                    "member self-service on {resource_type}"
                );
                // ...with the concrete row attached too (gitssh's shape).
                let own_row = Resource::new(resource_type)
                    .with_id(Uuid::new_v4())
                    .with_owner(actor.id);
                assert!(evaluate(&actor, &floor, action, &own_row).is_allow());
                // Another user's row never fires: User-level grants require
                // the owner match, so cross-user isolation holds by engine
                // semantics, not by the absence of grants.
                let foreign = Resource::new(resource_type).with_owner(other);
                assert!(
                    evaluate(&actor, &floor, action, &foreign).is_deny(),
                    "cross-user {action} on {resource_type}"
                );
                // A resource without any owner facts (admin-shaped checks)
                // is not covered either.
                assert!(
                    !evaluate(&actor, &floor, action, &Resource::new(resource_type)).is_allow()
                );
            }
            // Admin boundary: the floor's verbs are distinct actions — an
            // ordinary read/update/delete/admin check is not widened by it,
            // even against the actor's own row.
            let own = Resource::new(resource_type).with_owner(actor.id);
            for admin in [Action::Read, Action::Update, Action::Delete] {
                assert!(
                    evaluate(&actor, &floor, admin, &own).is_deny(),
                    "floor must not widen {admin} on {resource_type}"
                );
            }
        }
        // Deployment administration is untouched: nothing in the floor
        // covers the site pseudo-resource or any org-scoped type.
        assert!(evaluate(&actor, &floor, Action::Update, &Resource::new("deployment")).is_deny());
        assert!(
            evaluate(
                &actor,
                &floor,
                Action::Create,
                &Resource::new(resources::ORGANIZATION)
            )
            .is_deny()
        );
    }

    #[test]
    fn personal_floor_yields_to_explicit_denies() {
        use super::super::resolve::personal_self_service_floor;
        let floor = personal_self_service_floor();
        let actor = self_service_actor();
        let org = actor.memberships[0];
        let own = Resource::new("webpush_subscription")
            .with_owner(actor.id)
            .in_org(org);
        // An org-level deny outranks the floor through the level ladder.
        let grants: Vec<Grant> = floor
            .iter()
            .cloned()
            .chain(std::iter::once(Grant::deny(
                Level::Org,
                "webpush_subscription",
                "*",
                Some(org),
            )))
            .collect();
        assert_eq!(
            evaluate(&actor, &grants, Action::UpdatePersonal, &own).reason_code(),
            "explicit_deny"
        );
        // A site-level deny too.
        let grants: Vec<Grant> = floor
            .iter()
            .cloned()
            .chain(std::iter::once(Grant::deny(Level::Site, "*", "*", None)))
            .collect();
        assert_eq!(
            evaluate(&actor, &grants, Action::ReadPersonal, &own).reason_code(),
            "explicit_deny"
        );
        // Even a User-level deny on the same pair beats the floor allow.
        let grants: Vec<Grant> = floor
            .iter()
            .cloned()
            .chain(std::iter::once(Grant::deny(
                Level::User,
                "webpush_subscription",
                "read_personal",
                None,
            )))
            .collect();
        assert_eq!(
            evaluate(&actor, &grants, Action::ReadPersonal, &own).reason_code(),
            "explicit_deny"
        );
    }

    #[test]
    fn personal_floor_still_intersects_pat_scopes() {
        use super::super::resolve::personal_self_service_floor;
        let floor = personal_self_service_floor();
        let mut actor = self_service_actor();
        let row = Uuid::new_v4();
        let own = Resource::new(resources::USER)
            .with_id(row)
            .with_owner(actor.id);

        // A `read`-only PAT never reaches a personal verb (and vice versa):
        // the credential tiers the personal lanes pin survive the floor.
        actor.scope = Some(personal_scope(&[("*", "read")], vec![]));
        assert_eq!(
            evaluate(&actor, &floor, Action::ReadPersonal, &own).reason_code(),
            "scope_denied"
        );
        // The matching personal names allow the owner's own row...
        actor.scope = Some(personal_scope(&[("*", "read_personal")], vec![]));
        assert!(evaluate(&actor, &floor, Action::ReadPersonal, &own).is_allow());
        assert_eq!(
            evaluate(&actor, &floor, Action::UpdatePersonal, &own).reason_code(),
            "scope_denied"
        );
        actor.scope = Some(personal_scope(&[("*", "update_personal")], vec![]));
        assert!(evaluate(&actor, &floor, Action::UpdatePersonal, &own).is_allow());
        // An empty scope list fails closed against the floor.
        actor.scope = Some(personal_scope(&[], vec![]));
        assert_eq!(
            evaluate(&actor, &floor, Action::ReadPersonal, &own).reason_code(),
            "scope_denied"
        );
        // `libredev:all` (unpinned) covers the personal verbs.
        actor.scope = Some(personal_scope(&[("*", "*")], vec![]));
        assert!(evaluate(&actor, &floor, Action::UpdatePersonal, &own).is_allow());
        // A resource-allow-listed credential stays pinned: its own row id
        // must be listed (the engine answers the check at the row address),
        // and an unrelated allow-list denies fail-closed.
        actor.scope = Some(personal_scope(&[("*", "*")], vec![Uuid::new_v4()]));
        assert_eq!(
            evaluate(&actor, &floor, Action::UpdatePersonal, &own).reason_code(),
            "scope_denied"
        );
        actor.scope = Some(personal_scope(&[("*", "*")], vec![row]));
        assert!(evaluate(&actor, &floor, Action::UpdatePersonal, &own).is_allow());
    }

    #[test]
    fn coder_agents_floor_binds_owners_denies_and_scopes_exactly() {
        use super::super::resolve::{
            CODER_AGENTS_RESOURCES, coder_agents_owner_floor, personal_self_service_floor,
        };
        let floor = coder_agents_owner_floor();
        let actor = self_service_actor();
        let org = actor.memberships[0];
        let other = Uuid::new_v4();
        for resource_type in CODER_AGENTS_RESOURCES.iter().copied() {
            let row = Uuid::new_v4();
            // The owner reaches every verb on their OWN row (the lane's
            // floor is a User-level wildcard, like the workspace floor)...
            let own = Resource::new(resource_type)
                .with_id(row)
                .with_owner(actor.id)
                .in_org(org);
            for action in [
                Action::Read,
                Action::Update,
                Action::Delete,
                Action::Share,
                Action::Run,
                Action::ReadSecret,
            ] {
                assert!(
                    evaluate(&actor, &floor, action, &own).is_allow(),
                    "owner {action} on {resource_type}"
                );
            }
            // ...and nothing else: a peer's row never fires (User-level
            // grants need the owner match)...
            let foreign = Resource::new(resource_type)
                .with_id(Uuid::new_v4())
                .with_owner(other)
                .in_org(org);
            for action in [Action::Read, Action::Run, Action::ReadSecret] {
                assert!(
                    evaluate(&actor, &floor, action, &foreign).is_deny(),
                    "floor must not widen {action} on a foreign {resource_type}"
                );
            }
            // ...and an unowned type-set question (create gating) is NOT
            // answered by the floor: create needs a role or site grant.
            assert!(
                evaluate(
                    &actor,
                    &floor,
                    Action::Create,
                    &Resource::new(resource_type).in_org(org)
                )
                .is_deny(),
                "floor must not answer create on {resource_type}"
            );
            // The personal floor stays out of the vertical: neither the
            // ordinary read nor the personal verbs on a coder-agents row
            // are covered by the seeded personal wildcards (and the
            // personal self-service resource list deliberately does not
            // gain any coder-agents type).
            let own_row = Resource::new(resource_type).with_owner(actor.id);
            assert!(
                evaluate(
                    &actor,
                    &personal_self_service_floor(),
                    Action::Read,
                    &own_row
                )
                .is_deny(),
                "personal floor must not widen read on {resource_type}"
            );
            assert!(
                evaluate(
                    &actor,
                    &personal_self_service_floor(),
                    Action::UpdatePersonal,
                    &own_row
                )
                .is_deny(),
                "personal floor must not widen update_personal on {resource_type}"
            );
        }

        // Explicit denies outrank the floor through the level ladder...
        let grants: Vec<Grant> = floor
            .iter()
            .cloned()
            .chain(std::iter::once(Grant::deny(
                Level::Org,
                resources::CODER_CHAT,
                "*",
                Some(org),
            )))
            .collect();
        let own_chat = Resource::new(resources::CODER_CHAT)
            .with_id(Uuid::new_v4())
            .with_owner(actor.id)
            .in_org(org);
        assert_eq!(
            evaluate(&actor, &grants, Action::Run, &own_chat).reason_code(),
            "explicit_deny"
        );

        // ...and the credential ceiling always wins. A `coder_agents:run`
        // credential (plan pair (coder_chat, run)) allows run at the row
        // address, denies read/update (the action side is narrow), and an
        // allow-list-pinned credential is exactly pinned to its row id:
        // other rows and organization-addressed checks fail closed.
        let mut scoped = actor.clone();
        scoped.scope = Some(personal_scope(&[("coder_chat", "run")], vec![]));
        assert!(evaluate(&scoped, &floor, Action::Run, &own_chat).is_allow());
        assert_eq!(
            evaluate(&scoped, &floor, Action::Read, &own_chat).reason_code(),
            "scope_denied"
        );
        assert_eq!(
            evaluate(&scoped, &floor, Action::ReadSecret, &own_chat).reason_code(),
            "scope_denied"
        );
        scoped.scope = Some(personal_scope(
            &[("coder_chat", "run")],
            vec![own_chat.id.expect("row id")],
        ));
        assert!(evaluate(&scoped, &floor, Action::Run, &own_chat).is_allow());
        assert_eq!(
            evaluate(
                &scoped,
                &floor,
                Action::Run,
                &Resource::new(resources::CODER_CHAT)
                    .with_id(Uuid::new_v4())
                    .with_owner(actor.id)
                    .in_org(org),
            )
            .reason_code(),
            "scope_denied"
        );
        assert_eq!(
            evaluate(
                &scoped,
                &floor,
                Action::Run,
                &Resource::new(resources::CODER_CHAT)
                    .with_owner(actor.id)
                    .in_org(org),
            )
            .reason_code(),
            "scope_denied"
        );
    }

    #[test]
    fn coder_acl_entries_answer_only_their_stored_verbs() {
        // ACL shares vote at OrgMember level for the named principals, but
        // a stored `read` never answers `run`, and a stored `run` never
        // answers `read_secret` (secret metadata stays role/owner-only).
        let org = Uuid::new_v4();
        let peer = Uuid::new_v4();
        let group = Uuid::new_v4();
        let mut actor = user_actor(peer);
        actor.memberships.push(org);
        let chat = Resource::new(resources::CODER_CHAT)
            .with_id(Uuid::new_v4())
            .with_owner(Uuid::new_v4())
            .in_org(org)
            .with_acl(Acl::from_columns(
                &serde_json::json!({ peer.to_string(): ["read"] }),
                &serde_json::json!({ group.to_string(): ["run"] }),
            ));
        assert!(evaluate(&actor, &[], Action::Read, &chat).is_allow());
        assert_eq!(
            evaluate(&actor, &[], Action::Run, &chat).reason_code(),
            "not_permitted"
        );
        assert_eq!(
            evaluate(&actor, &[], Action::Update, &chat).reason_code(),
            "not_permitted"
        );
        // Through the group entry the run verb fires, still nothing wider.
        let mut group_actor = user_actor(Uuid::new_v4());
        group_actor.memberships.push(org);
        group_actor.groups.push(group);
        assert!(evaluate(&group_actor, &[], Action::Run, &chat).is_allow());
        assert!(evaluate(&group_actor, &[], Action::ReadSecret, &chat).is_deny());
        assert!(evaluate(&group_actor, &[], Action::Share, &chat).is_deny());
    }
}
