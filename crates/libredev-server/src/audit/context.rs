//! Request-scoped identity and authorization inputs for audit recording and search.

use std::collections::BTreeSet;

use uuid::Uuid;

/// Organization attached to a request by the authentication or organization
/// middleware. A resource-specific organization takes precedence over it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuditOrganization(pub Uuid);

/// Resolved permission to read audit entries.
///
/// The search handler builds this from the request-scoped
/// [`crate::authorization::Authorizer`] (see `api::resolve_access`): the
/// bare `audit_log` resource decision decides site-wide access, and the
/// per-organization decisions build `organization_ids`. Because the engine
/// has already intersected role authority with the credential's plain
/// scopes and resource allow-list (a pinned credential never answers the
/// bare type-set question, so an owner PAT allow-listed to one organization
/// is never site-wide) and explicit denies decide before allows at the
/// voting level, this value is always an output of the shared engine —
/// never a hand-rolled role query.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditAccess {
    /// Authenticated actor used by the `me` search filter.
    pub actor_id: Uuid,
    /// True for site-wide auditors (site wildcard owners on an unrestricted
    /// credential and holders of site-level `audit_log/read`). False
    /// restricts reads to `organization_ids`.
    pub site_wide: bool,
    /// Organizations in which the actor's `audit_log/read` decision allows.
    pub organization_ids: BTreeSet<Uuid>,
}

impl AuditAccess {
    /// Site-wide read access for `actor_id`.
    #[must_use]
    pub fn site_wide(actor_id: Uuid) -> Self {
        Self {
            actor_id,
            site_wide: true,
            organization_ids: BTreeSet::new(),
        }
    }

    /// Read access limited to `organization_ids`.
    #[must_use]
    pub fn for_organizations(actor_id: Uuid, organization_ids: BTreeSet<Uuid>) -> Self {
        Self {
            actor_id,
            site_wide: false,
            organization_ids,
        }
    }

    /// Organization restriction to apply in the store query. `None` means
    /// site-wide access; an empty set intentionally matches no rows.
    #[must_use]
    pub fn organization_scope(&self) -> Option<&BTreeSet<Uuid>> {
        (!self.site_wide).then_some(&self.organization_ids)
    }

    /// Whether this access includes `organization_id`.
    #[must_use]
    pub fn allows_organization(&self, organization_id: Uuid) -> bool {
        self.site_wide || self.organization_ids.contains(&organization_id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn organization_scope_separates_site_wide_from_narrowed_access() {
        let actor = Uuid::new_v4();
        let allowed = Uuid::new_v4();
        let other = Uuid::new_v4();
        let access = AuditAccess::for_organizations(actor, BTreeSet::from([allowed]));
        assert!(access.allows_organization(allowed));
        assert!(!access.allows_organization(other));
        assert_eq!(
            access.organization_scope(),
            Some(&BTreeSet::from([allowed]))
        );
        let site = AuditAccess::site_wide(actor);
        assert!(site.allows_organization(allowed));
        assert!(site.allows_organization(other));
        assert_eq!(site.organization_scope(), None);
    }
}
