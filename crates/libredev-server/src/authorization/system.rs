//! System-restricted DB access markers (spec 18 section 6 hard requirement
//! item 17) and the synthetic system actors they imply (spec 03).
//!
//! Convention: every control-plane path that intentionally skips per-user
//! RBAC must obtain its [`SystemRestricted`] token through
//! [`as_system_restricted`] at the call site, e.g.
//!
//! ```text
//! let db = DbActor::system(as_system_restricted("dormancy"));
//! ```
//!
//! The name `as_system_restricted` is the grep gate: a CI check counts call
//! sites of this function and flags any new RBAC-skipping path that does not
//! route through it. Do not add alternative spellings.

use crate::authorization::{
    engine::{Decision, evaluate},
    model::{Action, Actor, Grant, Level, Resource},
};

/// Proof token that a system path was explicitly marked as skipping user
/// RBAC. Only [`as_system_restricted`] constructs it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SystemRestricted {
    /// Subsystem name recorded in logs and `additional_fields.automatic_actor`.
    pub subsystem: &'static str,
}

/// Establish the greppable bypass marker (spec 18 item 17). Every call site
/// is an auditable, name-searchable decision to skip user authorization.
#[must_use]
pub const fn as_system_restricted(subsystem: &'static str) -> SystemRestricted {
    SystemRestricted { subsystem }
}

/// The actor type repositories accept (spec 03 "DB fail-closed"): either a
/// resolved user actor (queries must apply role filters) or an explicitly
/// marked system actor (the marker is the audit trail, not a silent hole).
#[derive(Clone, Debug)]
pub enum DbActor {
    User(Actor),
    System(SystemRestricted),
}

impl DbActor {
    /// Wrap a resolved user actor.
    #[must_use]
    pub fn user(actor: Actor) -> Self {
        Self::User(actor)
    }

    /// Wrap a marker obtained from [`as_system_restricted`].
    #[must_use]
    pub fn system(marker: SystemRestricted) -> Self {
        Self::System(marker)
    }

    /// The user behind this actor, when it is one.
    #[must_use]
    pub fn user_id(&self) -> Option<uuid::Uuid> {
        match self {
            Self::User(actor) => Some(actor.id),
            Self::System(_) => None,
        }
    }

    /// The subsystem name, when this is a system actor.
    #[must_use]
    pub fn subsystem(&self) -> Option<&'static str> {
        match self {
            Self::User(_) => None,
            Self::System(marker) => Some(marker.subsystem),
        }
    }
}

/// Synthetic system role contents (spec 03: "System actor whose synthetic
/// roles grant only the needed permissions"). This table is the single place
/// where system authority is defined; lanes add their subsystem row when the
/// subsystem lands. Unknown subsystems hold no permissions at all (a marker
/// alone never grants anything).
const SYSTEM_GRANTS: &[(&str, Level, &str, &str)] = &[
    // The documented spec 03 example: dormancy may update and stop dormant
    // workspaces in any organization, nothing else.
    ("dormancy", Level::Org, "workspace", "update"),
    ("dormancy", Level::Org, "workspace", "stop"),
    // The schedule sweeper (spec 18 item 17): reads due schedules and drives
    // workspace lifecycle transitions org-wide, nothing else.
    ("schedules", Level::Org, "workspace", "read"),
    ("schedules", Level::Org, "workspace", "update"),
    ("schedules", Level::Org, "workspace", "start"),
    ("schedules", Level::Org, "workspace", "stop"),
    // The prebuild reconciler (R4.1): maintains pool members org-wide and
    // reads templates to resolve build targets, nothing else.
    ("prebuilds", Level::Org, "workspace", "read"),
    ("prebuilds", Level::Org, "workspace", "create"),
    ("prebuilds", Level::Org, "workspace", "update"),
    ("prebuilds", Level::Org, "workspace", "stop"),
    ("prebuilds", Level::Org, "template", "read"),
];

/// The synthetic grants for `subsystem`, evaluated scope-free (org-level
/// rows fire in every organization).
#[must_use]
pub fn system_grants(subsystem: &str) -> Vec<Grant> {
    SYSTEM_GRANTS
        .iter()
        .filter(|(name, ..)| *name == subsystem)
        .map(|(_, level, resource_type, action)| {
            Grant::allow(*level, *resource_type, *action, None)
        })
        .collect()
}

/// Evaluate a background action for a system subsystem against its synthetic
/// grants. Pure and log-friendly; used by background jobs and the audit
/// `automatic_actor` path before they mutate.
#[must_use]
pub fn authorize_system(marker: SystemRestricted, action: Action, resource: &Resource) -> Decision {
    let actor = Actor::system(marker.subsystem);
    let grants = system_grants(marker.subsystem);
    evaluate(&actor, &grants, action, resource)
}

#[cfg(test)]
mod tests {
    use uuid::Uuid;

    use super::*;
    use crate::authorization::model::resources;

    #[test]
    fn system_actor_holds_only_registered_grants() {
        let marker = as_system_restricted("dormancy");
        let workspace = Resource::new(resources::WORKSPACE).with_id(Uuid::new_v4());
        assert!(authorize_system(marker, Action::Update, &workspace).is_allow());
        assert!(authorize_system(marker, Action::Stop, &workspace).is_allow());
        assert!(authorize_system(marker, Action::Delete, &workspace).is_deny());
        let template = Resource::new(resources::TEMPLATE).with_id(Uuid::new_v4());
        assert!(authorize_system(marker, Action::Read, &template).is_deny());
    }

    #[test]
    fn schedules_holds_workspace_lifecycle_only() {
        let marker = as_system_restricted("schedules");
        let workspace = Resource::new(resources::WORKSPACE).with_id(Uuid::new_v4());
        for action in [Action::Read, Action::Update, Action::Start, Action::Stop] {
            assert!(
                authorize_system(marker, action, &workspace).is_allow(),
                "sweeper needs workspace {action}"
            );
        }
        assert!(authorize_system(marker, Action::Delete, &workspace).is_deny());
        let template = Resource::new(resources::TEMPLATE).with_id(Uuid::new_v4());
        assert!(authorize_system(marker, Action::Read, &template).is_deny());
    }

    #[test]
    fn unregistered_system_subsystem_holds_nothing() {
        let marker = as_system_restricted("not-a-subsystem");
        let workspace = Resource::new(resources::WORKSPACE);
        assert!(authorize_system(marker, Action::Update, &workspace).is_deny());
        assert_eq!(system_grants("not-a-subsystem"), Vec::new());
    }
}
