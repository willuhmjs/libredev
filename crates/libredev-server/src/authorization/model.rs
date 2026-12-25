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
    /// Scoped provisioner daemon keys (`provisioner_keys` rows). The
    /// `read` verb lists/reads rows; `create` mints one-time tokens;
    /// `delete` revokes. The daemon plane's claim-time revocation check
    /// rides the row's existence, so `delete` is the enforcement lever.
    pub const PROVISIONER_KEY: &str = "provisioner_key";
    /// Self-hosted workspace proxies (`workspace_proxies` rows). A
    /// site-scoped deployment resource: `read` lists/reads rows, `create`
    /// mints one-time proxy credentials, `delete` revokes. The proxy plane
    /// (`/workspaceproxies/me/*`) authenticates through the proxy
    /// credential itself, not through this resource.
    pub const WORKSPACE_PROXY: &str = "workspace_proxy";
    /// Runtime IdP synchronization settings (`idpsync_settings` rows). A
    /// bare resource addresses deployment defaults and organization sync and
    /// requires site authority; `Resource::in_org` addresses one
    /// organization's group/role settings. `read` opens settings and
    /// administrative claim discovery, while `update` changes settings.
    /// Role-mapping writes additionally require `update` on
    /// [`ASSIGN_ORG_ROLE`] in the same organization for every changed row.
    pub const IDPSYNC_SETTINGS: &str = "idpsync_settings";
    /// Raw provisioner (Terraform) state of `workspace_builds` rows. The
    /// state blob embeds provider credentials and minted agent tokens, so
    /// workspace read alone never opens it: no built-in role grants this
    /// type, and only the site wildcard (deployment owner) or an explicit
    /// operator-granted role ever does. Debug reads check `read` against
    /// it; the corrupted-state escape hatch checks `update`.
    pub const WORKSPACE_BUILD_STATE: &str = "workspace_build_state";
    /// `mesh_instances` rows.
    pub const MESH_INSTANCE: &str = "mesh_instance";
    /// Agent firewall policy rows (`agent_firewall_policies` and its
    /// version history). Organization-scoped: `read` opens policy and
    /// publish-history reads, `update` publishes new versions. Decision
    /// trail reads are gated by `workspace/read` (agent timelines) and
    /// `audit_log/read` (organization-wide), not by this type.
    pub const AGENT_FIREWALL: &str = "agent_firewall";
    /// `OAuth2` provider client registry (`oauth2_clients`). Organization-
    /// scoped: `read` opens client listing, `create`/`update`/`delete`
    /// gate the management mutations (including secret rotation, which is
    /// an `update` on the owning client). The token/authorize data plane
    /// is authenticated by client credentials, not by these grants.
    pub const OAUTH2_APP: &str = "oauth2_app";
    /// `coder_chats` rows (coder-agents vertical). Owner floor for the
    /// creator's own chats; organization roles and same-organization
    /// user/group ACLs carry delegation. `run` stays distinct from
    /// `read`/`update` so a read-only share cannot invoke models.
    pub const CODER_CHAT: &str = "coder_chat";
    /// Chat attachments (`coder_attachments`). Authorization is always
    /// derived from the parent chat: upload requires the parent's
    /// `update` plus the `coder_agents:create` scope, read/delete require
    /// the corresponding parent authority. There is no independent ACL,
    /// so id-bearing checks resolve the parent chat's owner/org/ACL facts
    /// (a missing or soft-deleted parent denies).
    pub const CODER_ATTACHMENT: &str = "coder_attachment";
    /// `ai_providers` rows. Organization administrators and the creator
    /// manage the row and its credential metadata; ordinary members hold
    /// `read`/`run` only through roles or the row's ACL. `read_secret`
    /// opens credential metadata only — it never returns plaintext and is
    /// never ACL-grantable.
    pub const AI_PROVIDER: &str = "ai_provider";
    /// Outbound MCP server configuration (`mcp_servers`). Administration
    /// and credentials follow the provider rules; invoking a tool
    /// additionally requires `run` beyond the row's read authority.
    pub const MCP_SERVER: &str = "mcp_server";
    /// Skill rows (`user_skills` and `organization_skills`). Personal rows
    /// carry a user-owner floor with no organization; shared
    /// organization rows use organization roles and same-organization
    /// ACLs. Skill content is instruction text and is never auto-executed.
    pub const CODER_SKILL: &str = "coder_skill";
}

/// The action being attempted. Role grants and ACLs store actions as
/// strings; this enum is the validated wire vocabulary, and `*` in stored
/// data matches every variant. Lanes extend this set with the verbs their
/// resources support; unknown strings fail validation, never evaluation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Action {
    /// Inspect a resource.
    Read,
    /// Inspect the actor's own resources (the self-service verb, matching
    /// the wire `RbacAction::read_personal`).
    ReadPersonal,
    /// Inspect a resource's credential METADATA (`configured`, labels,
    /// rotation status). Plaintext is never a valid outcome of this verb,
    /// matching the wire `RbacAction::read_secret`, and it is never
    /// ACL-grantable (role/ownership authority only).
    ReadSecret,
    /// Create a resource.
    Create,
    /// Modify a resource.
    Update,
    /// Modify the actor's own resources (the self-service verb, matching
    /// the wire `RbacAction::update_personal`).
    UpdatePersonal,
    /// Remove a resource.
    Delete,
    /// Stop a running workspace.
    Stop,
    /// Start a stopped workspace.
    Start,
    /// Open an interactive session (terminal / application connect).
    Connect,
    /// Invoke a coder-agents resource's runtime capability: run a chat
    /// run, complete through a provider, call an MCP tool. Kept distinct
    /// from `read`/`update` so read-only shares cannot invoke models
    /// (matching the wire `RbacAction::run`).
    Run,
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
            Self::ReadPersonal => "read_personal",
            Self::ReadSecret => "read_secret",
            Self::Create => "create",
            Self::Update => "update",
            Self::UpdatePersonal => "update_personal",
            Self::Delete => "delete",
            Self::Stop => "stop",
            Self::Start => "start",
            Self::Connect => "connect",
            Self::Run => "run",
            Self::Share => "share",
            Self::Assign => "assign",
            Self::Unassign => "unassign",
        }
    }

    /// Every action, for catalog surfaces.
    pub const ALL: &[Action] = &[
        Action::Read,
        Action::ReadPersonal,
        Action::ReadSecret,
        Action::Create,
        Action::Update,
        Action::UpdatePersonal,
        Action::Delete,
        Action::Stop,
        Action::Start,
        Action::Connect,
        Action::Run,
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
    /// concrete id. `None` asks the type-set question ("this action on
    /// this type, wherever it lands"): an allow-list of concrete ids
    /// never covers it — only a scope that addresses any resource can.
    /// The engine reaches this through [`Resource::scope_address`], so a
    /// check pinned to a concrete row (its id) or to a concrete
    /// organization (its org) is answered by that address, and the id
    /// list constrains wildcard/type-set grants instead of ignoring them.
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
            // A pure type-set question ("any row of this type") is only
            // covered by a scope that addresses any resource. Concrete-id
            // allow-lists pin the scope to those ids; creating or acting
            // on a row outside the list — which is exactly what an
            // unaddressed type-set question authorizes — is refused.
            None => self.any_resource,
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

    /// The address the token-scope id side answers against (see
    /// [`Scope::permits`]): the concrete row id when the check is about
    /// one instance; otherwise the concrete organization when the check is
    /// pinned inside one (collection/mint checks, so an allow-list naming
    /// that organization still covers them); `None` for the pure
    /// "any row, any organization" type-set question, which only
    /// allow-list-free scopes cover.
    #[must_use]
    pub fn scope_address(&self) -> Option<Uuid> {
        self.id.or(self.organization)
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
        // An unaddressed type-set question ("any workspace") is not covered
        // by a concrete-id allow-list: it would authorize rows the list
        // never named. The allow-list-pinned organization above WAS an
        // address (engine routes checks through `Resource::scope_address`).
        assert!(!scope.permits(resources::WORKSPACE, Action::Read, None));
    }

    #[test]
    fn scope_type_set_questions_need_an_unpinned_scope() {
        let pinned = Uuid::new_v4();
        let listed = Scope {
            name: "listed".to_owned(),
            allow: vec![("*".to_owned(), "*".to_owned())],
            resources: vec![pinned],
            any_resource: false,
        };
        // `libredev:all` plus an allow-list: listed ids pass any action,
        // other ids fail, and unaddressed type-set questions fail closed.
        assert!(listed.permits(resources::USER, Action::Delete, Some(pinned)));
        assert!(!listed.permits(resources::USER, Action::Delete, Some(Uuid::new_v4())));
        assert!(!listed.permits(resources::ORGANIZATION, Action::Create, None));
        // The same action side without an allow-list answers the type-set
        // question.
        let free = Scope {
            name: "free".to_owned(),
            allow: vec![("*".to_owned(), "*".to_owned())],
            resources: Vec::new(),
            any_resource: true,
        };
        assert!(free.permits(resources::ORGANIZATION, Action::Create, None));
        assert!(free.permits("deployment", Action::Update, None));
    }

    #[test]
    fn scope_address_prefers_the_row_then_the_pinned_organization() {
        let org = Uuid::new_v4();
        let row = Uuid::new_v4();
        assert_eq!(
            Resource::new(resources::WORKSPACE)
                .with_id(row)
                .in_org(org)
                .scope_address(),
            Some(row)
        );
        assert_eq!(
            Resource::new(resources::ORGANIZATION)
                .in_org(org)
                .scope_address(),
            Some(org)
        );
        assert_eq!(Resource::new(resources::ORGANIZATION).scope_address(), None);
    }

    #[test]
    fn personal_actions_parse_and_stay_distinct() {
        // Advertised wire spellings (libredev-types `RbacAction`) parse
        // into the engine's variants and round-trip through `as_str`; they
        // are distinct verbs — a grant of one never answers a check for
        // the other.
        assert_eq!(
            "read_personal".parse::<Action>().unwrap(),
            Action::ReadPersonal
        );
        assert_eq!(
            "update_personal".parse::<Action>().unwrap(),
            Action::UpdatePersonal
        );
        assert_eq!(Action::ReadPersonal.as_str(), "read_personal");
        assert_eq!(Action::UpdatePersonal.as_str(), "update_personal");
        assert_ne!(Action::ReadPersonal, Action::Read);
        assert_ne!(Action::UpdatePersonal, Action::Update);
        assert!(Action::ALL.contains(&Action::ReadPersonal));
        assert!(Action::ALL.contains(&Action::UpdatePersonal));
        let scope = Scope {
            name: "personal".to_owned(),
            allow: vec![("*".to_owned(), "update_personal".to_owned())],
            resources: Vec::new(),
            any_resource: true,
        };
        let any = Uuid::new_v4();
        assert!(scope.permits(resources::USER, Action::UpdatePersonal, Some(any)));
        assert!(!scope.permits(resources::USER, Action::Update, Some(any)));
        assert!(!scope.permits(resources::USER, Action::ReadPersonal, Some(any)));
    }

    #[test]
    fn coder_agents_resource_constants_use_the_canonical_spellings() {
        // These strings are the wire/DDL/probe agreement for the vertical
        // (plan §3.1); a rename must be a deliberate, coordinated change.
        assert_eq!(resources::CODER_CHAT, "coder_chat");
        assert_eq!(resources::CODER_ATTACHMENT, "coder_attachment");
        assert_eq!(resources::AI_PROVIDER, "ai_provider");
        assert_eq!(resources::MCP_SERVER, "mcp_server");
        assert_eq!(resources::CODER_SKILL, "coder_skill");
    }

    #[test]
    fn idpsync_settings_resource_uses_site_and_organization_addresses() {
        assert_eq!(resources::IDPSYNC_SETTINGS, "idpsync_settings");

        let deployment = Resource::new(resources::IDPSYNC_SETTINGS);
        assert_eq!(deployment.scope_address(), None);
        assert_eq!(deployment.owner, None);
        assert_eq!(deployment.organization, None);

        let organization = Uuid::new_v4();
        let org = Resource::new(resources::IDPSYNC_SETTINGS).in_org(organization);
        assert_eq!(org.scope_address(), Some(organization));
        assert_eq!(org.owner, None);
    }

    #[test]
    fn run_and_read_secret_are_distinct_verbs() {
        // Advertised wire spellings (`RbacAction::run` /
        // `RbacAction::read_secret`) parse into the engine's variants and
        // round-trip; a grant of a base verb never answers a check for the
        // new verbs and vice versa.
        assert_eq!("run".parse::<Action>().expect("run"), Action::Run);
        assert_eq!(
            "read_secret".parse::<Action>().expect("read_secret"),
            Action::ReadSecret
        );
        assert_eq!(Action::Run.as_str(), "run");
        assert_eq!(Action::ReadSecret.as_str(), "read_secret");
        assert!(Action::ALL.contains(&Action::Run));
        assert!(Action::ALL.contains(&Action::ReadSecret));
        assert_ne!(Action::Run, Action::Update);
        assert_ne!(Action::ReadSecret, Action::Read);

        let run_grant = Grant::allow(Level::Org, resources::CODER_CHAT, "run", None);
        assert!(run_grant.matches(Action::Run, resources::CODER_CHAT));
        assert!(!run_grant.matches(Action::Update, resources::CODER_CHAT));
        let secret_grant = Grant::allow(Level::Org, resources::AI_PROVIDER, "read_secret", None);
        assert!(secret_grant.matches(Action::ReadSecret, resources::AI_PROVIDER));
        assert!(!secret_grant.matches(Action::Read, resources::AI_PROVIDER));
        let base_grant = Grant::allow(Level::Org, resources::CODER_CHAT, "read", None);
        assert!(!base_grant.matches(Action::Run, resources::CODER_CHAT));
        assert!(!base_grant.matches(Action::ReadSecret, resources::CODER_CHAT));

        // A read-only credential pair never covers running or secret reads.
        let scope = Scope {
            name: "coder-read".to_owned(),
            allow: vec![(resources::CODER_CHAT.to_owned(), "read".to_owned())],
            resources: Vec::new(),
            any_resource: true,
        };
        let id = Uuid::new_v4();
        assert!(!scope.permits(resources::CODER_CHAT, Action::Run, Some(id)));
        assert!(!scope.permits(resources::AI_PROVIDER, Action::ReadSecret, Some(id)));
    }
}
