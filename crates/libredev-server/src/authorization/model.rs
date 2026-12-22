//! Domain vocabulary for the authorization engine: leveled grants, actors,
//! resources, token scopes, ACLs, and the resource catalog.
//!
//! Everything here is plain data. The evaluator ([`super::engine`]) is a
//! pure function over these types; resolution from Postgres lives in
//! [`super::resolve`]. The permission authority is `role_grants` rows
//! (spec 26 DB4): `Grant` is their in-memory shape.
//!
//! ## Permission model (spec 03)
//!
//! A grant is `{ level, effect, resource_type, action }` with `*` valid on
//! either string dimension, optionally bound to one organization. Levels
//! form the precedence hierarchy Site > Org > `OrgMember` > User; the highest
//! level that votes decides, and within a level Deny beats Allow beats
//! abstention. OrgMember/User-level grants only fire on resources the actor
//! owns; Org-level grants only fire in organizations the actor is a member
//! of (the known-org asymmetry). ACL entries behave like an OrgMember-level
//! Allow for the named principals.

use std::{collections::BTreeMap, fmt, str::FromStr};

use uuid::Uuid;

/// Resource type names known to the engine. The wire `resource_type` is a
/// free string on the check endpoint; these constants are the canonical
/// spellings the DDL, probes, and role grants agree on. New domain tables
/// add their constant here.
pub mod resources {
    /// `workspaces` rows.
    pub const WORKSPACE: &str = "workspace";
    /// `templates` rows.
    pub const TEMPLATE: &str = "template";
    /// `template_versions` rows.
    pub const TEMPLATE_VERSION: &str = "template_version";
    /// `users` rows.
    pub const USER: &str = "user";
    /// `organizations` rows.
    pub const ORGANIZATION: &str = "organization";
    /// `groups` rows.
    pub const GROUP: &str = "group";
    /// `roles` / `role_assignments` rows (assignment ladder).
    pub const ASSIGN_ROLE: &str = "assign_role";
    /// Organization-scoped assignment ladder.
    pub const ASSIGN_ORG_ROLE: &str = "assign_org_role";
    /// `api_tokens` rows.
    pub const API_TOKEN: &str = "api_token";
    /// `audit_log` rows.
    pub const AUDIT_LOG: &str = "audit_log";
    /// `provisioner_jobs` rows.
    pub const PROVISIONER_JOB: &str = "provisioner_job";
    /// `mesh_instances` rows.
    pub const MESH_INSTANCE: &str = "mesh_instance";
}

/// The action being attempted. Role grants and ACLs store actions as
/// strings; this enum is the validated wire vocabulary, and `*` in stored
/// data matches every variant. Lanes extend this set with the verbs their
/// resources support; unknown strings fail validation, never evaluation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Action {
    /// Inspect a resource.
    Read,
    /// Create a resource.
    Create,
    /// Modify a resource.
    Update,
    /// Remove a resource.
    Delete,
    /// Stop a running workspace.
    Stop,
    /// Start a stopped workspace.
    Start,
    /// Open an interactive session (terminal / application connect).
    Connect,
    /// Share a resource via its ACL.
    Share,
    /// Assign a role (the ladder verb distinct from `create`).
    Assign,
    /// Remove an assigned role.
    Unassign,
}

impl Action {
    /// The stored spelling used in `role_grants.action` and ACL lists.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Create => "create",
            Self::Update => "update",
            Self::Delete => "delete",
            Self::Stop => "stop",
            Self::Start => "start",
            Self::Connect => "connect",
            Self::Share => "share",
            Self::Assign => "assign",
            Self::Unassign => "unassign",
        }
    }

    /// Every action, for catalog surfaces.
    pub const ALL: &[Action] = &[
        Action::Read,
        Action::Create,
        Action::Update,
        Action::Delete,
        Action::Stop,
        Action::Start,
        Action::Connect,
        Action::Share,
        Action::Assign,
        Action::Unassign,
    ];
}

impl fmt::Display for Action {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Parse error with a useful message for validation rejections.
#[derive(Clone, Copy, Debug)]
pub struct UnknownAction;

impl fmt::Display for UnknownAction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("unknown action")
    }
}

impl std::error::Error for UnknownAction {}

impl FromStr for Action {
    type Err = UnknownAction;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Action::ALL
            .iter()
            .copied()
            .find(|action| action.as_str() == s)
            .ok_or(UnknownAction)
    }
}

/// Precedence level of a grant (spec 03 levels).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Level {
    /// Site-wide authority; fires for any resource.
    Site,
    /// Authority inside one organization, gated on membership.
    Org,
    /// Owner-scoped authority inside an organization.
    OrgMember,
    /// Owner-scoped personal authority (org-free).
    User,
}

impl Level {
    /// The stored spelling used in `role_grants.level`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Site => "site",
            Self::Org => "org",
            Self::OrgMember => "org_member",
            Self::User => "user",
        }
    }
}

/// Parse error for [`Level::from_str`].
#[derive(Clone, Copy, Debug)]
pub struct UnknownLevel;

impl fmt::Display for UnknownLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("unknown grant level")
    }
}

impl std::error::Error for UnknownLevel {}

impl FromStr for Level {
    type Err = UnknownLevel;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "site" => Ok(Self::Site),
            "org" => Ok(Self::Org),
            "org_member" => Ok(Self::OrgMember),
            "user" => Ok(Self::User),
            _ => Err(UnknownLevel),
        }
    }
}

/// Grant effect within a level (deny-overrides: Deny beats Allow).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Effect {
    /// Permits the action.
    Allow,
    /// Refuses the action, overriding allows at the same or lower levels.
    Deny,
}

/// Parse error for [`Effect::from_str`].
#[derive(Clone, Copy, Debug)]
pub struct UnknownEffect;

impl fmt::Display for UnknownEffect {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("unknown grant effect")
    }
}

impl std::error::Error for UnknownEffect {}

impl FromStr for Effect {
    type Err = UnknownEffect;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "allow" => Ok(Self::Allow),
            "deny" => Ok(Self::Deny),
            _ => Err(UnknownEffect),
        }
    }
}

/// One row of `role_grants`: `{ level, effect, resource_type, action }`
/// with `*` wildcards on the two string dimensions. `org` carries the
/// organization an org-scope role was assigned in (see [`super::resolve`]
/// for the scope conventions); site-scope grants and synthetic system
/// grants carry `None`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Grant {
    /// Precedence level the grant votes at.
    pub level: Level,
    /// Allow or deny.
    pub effect: Effect,
    /// Resource type or `*`.
    pub resource_type: String,
    /// Action or `*`.
    pub action: String,
    /// Organization binding for org-scope role grants.
    pub org: Option<Uuid>,
}

impl Grant {
    /// An allow grant.
    #[must_use]
    pub fn allow(
        level: Level,
        resource_type: impl Into<String>,
        action: impl Into<String>,
        org: Option<Uuid>,
    ) -> Self {
        Self {
            level,
            effect: Effect::Allow,
            resource_type: resource_type.into(),
            action: action.into(),
            org,
        }
    }

    /// A deny grant (pure-negative roles like the workspace-creation ban).
    #[must_use]
    pub fn deny(
        level: Level,
        resource_type: impl Into<String>,
        action: impl Into<String>,
        org: Option<Uuid>,
    ) -> Self {
        Self {
            level,
            effect: Effect::Deny,
            resource_type: resource_type.into(),
            action: action.into(),
            org,
        }
    }

    /// Whether the grant's `(resource_type, action)` cover the checked
    /// pair. Wildcards apply on either dimension.
    #[must_use]
    pub fn matches(&self, action: Action, resource_type: &str) -> bool {
        (self.resource_type == "*" || self.resource_type == resource_type)
            && (self.action == "*" || self.action == action.as_str())
    }
}

/// Who is asking: a user with their group ids and organization memberships,
/// or a synthetic system subsystem actor. The evaluator treats the two
/// kinds differently (system actors hold scope-free org grants).
#[derive(Clone, Debug)]
pub struct Actor {
    /// Actor id: the user id, nil for system actors.
    pub id: Uuid,
    /// Which kind of actor this is.
    pub kind: ActorKind,
    /// Group ids the actor belongs to (ACL resolution).
    pub groups: Vec<Uuid>,
    /// Organizations with an active membership row (known-org asymmetry).
    pub memberships: Vec<Uuid>,
    /// Token scope intersection, when the credential carries one.
    pub scope: Option<Scope>,
    /// The coarse authn `Role::Owner` bit, mirrored into a site wildcard
    /// grant by [`super::resolve`].
    pub deployment_owner: bool,
    /// Subsystem label for system actors; `None` for users.
    pub subsystem: Option<String>,
}

impl Actor {
    /// A user actor with no groups, memberships, or scope.
    #[must_use]
    pub fn user(id: Uuid) -> Self {
        Self {
            id,
            kind: ActorKind::User,
            groups: Vec::new(),
            memberships: Vec::new(),
            scope: None,
            deployment_owner: false,
            subsystem: None,
        }
    }

    /// A synthetic system actor for the named subsystem. The subsystem name
    /// is kept for logging; the grants come from [`super::system`].
    #[must_use]
    pub fn system(subsystem: &str) -> Self {
        Self {
            id: Uuid::nil(),
            kind: ActorKind::System,
            groups: Vec::new(),
            memberships: Vec::new(),
            scope: None,
            deployment_owner: false,
            subsystem: Some(subsystem.to_owned()),
        }
    }

    /// Subsystem name for system actors.
    #[must_use]
    pub fn subsystem(&self) -> Option<&str> {
        self.subsystem.as_deref()
    }

    /// Whether the actor holds a membership row in `organization`.
    #[must_use]
    pub fn is_member_of(&self, organization: Uuid) -> bool {
        self.memberships.contains(&organization)
    }
}

/// Actor kind discriminator.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ActorKind {
    /// A real user.
    User,
    /// A synthetic control-plane subsystem actor.
    System,
}

/// A token scope restricting a role-permitted decision (spec 03: final
/// decision is the intersection of roles and scope). `allow` pairs are
/// `(resource_type, action)` with `*` wildcards; `resources` is the
/// allow-list of concrete resource ids (workspace-agent and read-only API
/// token pattern).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Scope {
    /// Scope name for logs only.
    pub name: String,
    /// Permitted `(resource_type, action)` pairs.
    pub allow: Vec<(String, String)>,
    /// Concrete resource ids the scope may touch; empty with
    /// `any_resource == false` allows none.
    pub resources: Vec<Uuid>,
    /// Whether the scope covers any resource id.
    pub any_resource: bool,
}

impl Scope {
    /// Whether the scope covers the action on `resource_type` and the
    /// concrete id (`None` means the type-set / "any org" question, which a
    /// resource-id allow-list never refuses).
    #[must_use]
    pub fn permits(&self, resource_type: &str, action: Action, id: Option<Uuid>) -> bool {
        let action_allowed = self.allow.iter().any(|(grant_type, grant_action)| {
            (grant_type == "*" || grant_type == resource_type)
                && (grant_action == "*" || grant_action == action.as_str())
        });
        if !action_allowed {
            return false;
        }
        match id {
            // A type-set question is answered by the action side alone.
            None => true,
            Some(id) => self.any_resource || self.resources.contains(&id),
        }
    }
}

/// Row-level ACL facts (`user_acl` / `group_acl` jsonb columns):
/// principal id to granted action strings. An entry naming the action (or
/// `*`/`owner`) votes as an OrgMember-level Allow for that principal.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Acl {
    /// User-id keyed grants.
    pub users: BTreeMap<Uuid, Vec<String>>,
    /// Group-id keyed grants, firing for every member of the group.
    pub groups: BTreeMap<Uuid, Vec<String>>,
}

impl Acl {
    /// Whether the ACL names nobody.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.users.is_empty() && self.groups.is_empty()
    }

    /// Whether the ACL grants `action` to `actor` directly or through one
    /// of `member_of` groups.
    #[must_use]
    pub fn permits(&self, actor: Uuid, member_of: &[Uuid], action: Action) -> bool {
        let action = action.as_str();
        self.users
            .get(&actor)
            .is_some_and(|actions| permits_action(actions, action))
            || self.groups.iter().any(|(group, actions)| {
                member_of.contains(group) && permits_action(actions, action)
            })
    }

    /// Parse the two jsonb columns. Non-object values, malformed keys, and
    /// malformed action lists are ignored entry by entry: a garbage ACL
    /// grants nothing, it never errors the probe.
    #[must_use]
    pub fn from_columns(user_acl: &serde_json::Value, group_acl: &serde_json::Value) -> Self {
        Self {
            users: parse_acl_map(user_acl),
            groups: parse_acl_map(group_acl),
        }
    }
}

/// Whether a stored action list grants `action`; `*` and `owner` are the
/// all-actions aliases (the DDL's owner semantics for ACL entries).
fn permits_action(actions: &[String], action: &str) -> bool {
    actions
        .iter()
        .any(|stored| stored == action || stored == "*" || stored == "owner")
}

fn parse_acl_map(value: &serde_json::Value) -> BTreeMap<Uuid, Vec<String>> {
    let mut parsed = BTreeMap::new();
    let serde_json::Value::Object(entries) = value else {
        return parsed;
    };
    for (key, actions) in entries {
        let Ok(principal) = Uuid::parse_str(key) else {
            continue;
        };
        let serde_json::Value::Array(actions) = actions else {
            continue;
        };
        let actions = actions
            .iter()
            .filter_map(|action| action.as_str().map(str::to_owned))
            .collect::<Vec<_>>();
        if !actions.is_empty() {
            parsed.insert(principal, actions);
        }
    }
    parsed
}

/// The object being acted on. Builders mirror the spec's object model:
/// [`Resource::with_owner`] (owner fast-path), [`Resource::in_org`] (org
/// hierarchy), [`Resource::in_any_org`] (the "may I do this somewhere?"
/// UI-gating question), and [`Resource::with_acl`] for share checks.
#[derive(Clone, Debug)]
pub struct Resource {
    /// Resource type name, e.g. [`resources::WORKSPACE`].
    pub resource_type: String,
    /// Concrete row id, when the check is about one instance.
    pub id: Option<Uuid>,
    /// Owning user (owner fast-path at OrgMember/User level).
    pub owner: Option<Uuid>,
    /// Organization the row lives in, if org-owned.
    pub organization: Option<Uuid>,
    /// Type-set question: evaluate as if the resource could live in any
    /// organization (UI gating, create/list checks).
    pub any_org: bool,
    /// Row-level ACL shares.
    pub acl: Acl,
}

impl Resource {
    /// A bare type-set resource with no id, owner, or organization.
    #[must_use]
    pub fn new(resource_type: impl Into<String>) -> Self {
        Self {
            resource_type: resource_type.into(),
            id: None,
            owner: None,
            organization: None,
            any_org: false,
            acl: Acl::default(),
        }
    }

    /// Attach the concrete row id.
    #[must_use]
    pub fn with_id(mut self, id: Uuid) -> Self {
        self.id = Some(id);
        self
    }

    /// Attach the owning user.
    #[must_use]
    pub fn with_owner(mut self, owner: Uuid) -> Self {
        self.owner = Some(owner);
        self
    }

    /// Place the resource in an organization.
    #[must_use]
    pub fn in_org(mut self, organization: Uuid) -> Self {
        self.organization = Some(organization);
        self
    }

    /// Mark the type-set "in any organization" question.
    #[must_use]
    pub fn in_any_org(mut self) -> Self {
        self.any_org = true;
        self
    }

    /// Attach row-level ACL facts.
    #[must_use]
    pub fn with_acl(mut self, acl: Acl) -> Self {
        self.acl = acl;
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn action_roundtrips_through_its_stored_spelling() {
        for action in Action::ALL {
            assert_eq!(
                action.as_str().parse::<Action>().expect("roundtrip"),
                *action
            );
        }
        assert!("teleport".parse::<Action>().is_err());
    }

    #[test]
    fn level_and_effect_parse_stored_spellings() {
        assert_eq!("site".parse::<Level>().expect("site"), Level::Site);
        assert_eq!(
            "org_member".parse::<Level>().expect("member"),
            Level::OrgMember
        );
        assert!("tenant".parse::<Level>().is_err());
        assert_eq!("deny".parse::<Effect>().expect("deny"), Effect::Deny);
        assert!("maybe".parse::<Effect>().is_err());
    }

    #[test]
    fn grant_wildcards_match_either_dimension() {
        let wildcard = Grant::allow(Level::Site, "*", "*", None);
        assert!(wildcard.matches(Action::Delete, resources::WORKSPACE));
        let typed = Grant::allow(Level::Org, resources::WORKSPACE, "create", None);
        assert!(typed.matches(Action::Create, resources::WORKSPACE));
        assert!(!typed.matches(Action::Delete, resources::WORKSPACE));
        assert!(!typed.matches(Action::Create, resources::TEMPLATE));
    }

    #[test]
    fn acl_permits_by_user_group_and_wildcard() {
        let user = Uuid::new_v4();
        let group = Uuid::new_v4();
        let acl = Acl::from_columns(
            &serde_json::json!({ user.to_string(): ["read"] }),
            &serde_json::json!({ group.to_string(): ["update", "owner"] }),
        );
        assert!(acl.permits(user, &[], Action::Read));
        assert!(!acl.permits(user, &[], Action::Delete));
        assert!(acl.permits(Uuid::new_v4(), &[group], Action::Update));
        assert!(acl.permits(Uuid::new_v4(), &[group], Action::Delete));
        assert!(!acl.permits(Uuid::new_v4(), &[], Action::Update));
    }

    #[test]
    fn acl_from_columns_ignores_garbage() {
        let acl = Acl::from_columns(
            &serde_json::json!({ "not-a-uuid": ["read"], "u": "read" }),
            &serde_json::json!(null),
        );
        assert!(acl.is_empty());
    }

    #[test]
    fn scope_restricts_actions_and_resource_ids() {
        let allowed = Uuid::new_v4();
        let scope = Scope {
            name: "read-only".to_owned(),
            allow: vec![(resources::WORKSPACE.to_owned(), "read".to_owned())],
            resources: vec![allowed],
            any_resource: false,
        };
        assert!(scope.permits(resources::WORKSPACE, Action::Read, Some(allowed)));
        assert!(!scope.permits(resources::WORKSPACE, Action::Delete, Some(allowed)));
        assert!(!scope.permits(resources::WORKSPACE, Action::Read, Some(Uuid::new_v4())));
        // Type-set questions are not gated by the id allow-list.
        assert!(scope.permits(resources::WORKSPACE, Action::Read, None));
    }
}
