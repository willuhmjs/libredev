//! Request-scoped identity and authorization inputs for audit recording and search.

use std::collections::{BTreeMap, BTreeSet};

use uuid::Uuid;

/// Organization attached to a request by the authentication or organization
/// middleware. A resource-specific organization takes precedence over it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuditOrganization(pub Uuid);

/// Resolved permission to read audit entries.
///
/// Authentication middleware can insert this as an axum extension. The query
/// handler also resolves roles from Postgres when no extension is present.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditAccess {
    /// Authenticated actor used by the `me` search filter.
    pub actor_id: Uuid,
    /// True for site auditors and owners. False restricts reads to
    /// `organization_ids`.
    pub site_wide: bool,
    /// Organizations in which the actor has `audit_log:read`.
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

    /// Resolve the built-in auditor roles and explicit `audit_log:read`
    /// grants. Deny evaluation is performed by the role resolver before an
    /// access value is constructed.
    #[must_use]
    pub fn from_role_names(
        actor_id: Uuid,
        site_roles: &[&str],
        organization_roles: &BTreeMap<Uuid, Vec<String>>,
    ) -> Option<Self> {
        if site_roles.iter().any(|role| site_role_allows(role)) {
            return Some(Self::site_wide(actor_id));
        }
        let organization_ids = organization_roles
            .iter()
            .filter(|(_, roles)| roles.iter().any(|role| organization_role_allows(role)))
            .map(|(organization_id, _)| *organization_id)
            .collect::<BTreeSet<_>>();
        (!organization_ids.is_empty()).then(|| Self::for_organizations(actor_id, organization_ids))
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

fn site_role_allows(role: &str) -> bool {
    matches!(role, "owner" | "auditor" | "audit_log:read" | "*")
}

fn organization_role_allows(role: &str) -> bool {
    matches!(role, "organization-auditor" | "audit_log:read" | "*")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn organization_auditor_is_limited_to_assigned_organizations() {
        let actor = Uuid::new_v4();
        let allowed = Uuid::new_v4();
        let other = Uuid::new_v4();
        let roles = BTreeMap::from([
            (allowed, vec!["organization-auditor".to_owned()]),
            (other, vec!["organization-member".to_owned()]),
        ]);
        let access = AuditAccess::from_role_names(actor, &[], &roles).expect("auditor access");
        assert!(access.allows_organization(allowed));
        assert!(!access.allows_organization(other));
        assert!(!access.site_wide);
    }
}
