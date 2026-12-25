//! Credential records and the in-memory repository used by the server.

use std::{
    collections::{HashMap, HashSet},
    fmt,
    sync::Arc,
};

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use uuid::Uuid;

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("authn store failure: {0}")]
    Internal(String),
    #[error("authn record already exists: {0}")]
    Conflict(String),
}

impl From<StoreError> for crate::ApiError {
    fn from(error: StoreError) -> Self {
        match error {
            StoreError::Conflict(message) => Self::from(libredev_common::Error::conflict(message)),
            StoreError::Internal(message) => Self::from(
                libredev_common::Error::internal("Authentication store failed.")
                    .with_detail(message),
            ),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TokenKind {
    Session,
    Pat,
    Provisioner,
    OauthApp,
}

impl TokenKind {
    #[must_use]
    pub const fn token_type(self) -> &'static str {
        match self {
            Self::Session | Self::OauthApp => "at",
            Self::Pat => "pat",
            Self::Provisioner => "pr",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum AuthMethod {
    Password,
    Oidc,
    Passkey,
    Token,
    /// No interactive login method. Service accounts use API tokens only.
    None,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize)]
pub struct Amr(pub u8);

impl Amr {
    pub const PWD: Self = Self(1);
    pub const OTP: Self = Self(2);
    pub const WEBAUTHN: Self = Self(4);
    pub const MFA: Self = Self(8);

    #[must_use]
    pub const fn empty() -> Self {
        Self(0)
    }

    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    #[must_use]
    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum UserStatus {
    Active,
    Suspended,
    Dormant,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Member,
    Owner,
}

#[derive(Clone)]
pub struct UserRecord {
    pub id: Uuid,
    pub email: String,
    pub username: String,
    pub hashed_password: String,
    pub login_type: AuthMethod,
    pub role: Role,
    pub status: UserStatus,
    pub created_at: DateTime<Utc>,
    pub hashed_otp: Option<String>,
    pub otp_expires_at: Option<DateTime<Utc>>,
}

#[derive(Clone)]
pub struct TokenRecord {
    pub id: String,
    pub user_id: Uuid,
    pub kind: TokenKind,
    pub hashed_secret: String,
    pub scopes: Vec<String>,
    pub name: String,
    pub created_at: DateTime<Utc>,
    pub lifetime_secs: i64,
    pub last_used_at: Option<DateTime<Utc>>,
    pub last_used_ip: Option<String>,
    pub expires_at: DateTime<Utc>,
    pub absolute_expires_at: Option<DateTime<Utc>>,
    pub auth_method: AuthMethod,
    pub amr: Amr,
    pub revoked_at: Option<DateTime<Utc>>,
    pub csrf_token: Option<String>,
    pub pending_mfa: bool,
}

/// Reserved scope-entry prefix carrying a token's resource-id allow-list.
/// A token may pin the concrete resource ids it can reach; the ids ride the
/// credential's canonical `scopes` list as `resource:<uuid>` entries so every
/// [`AuthStore`] round-trips them without a bespoke record field. Handlers
/// accept them only through the validated `allowed_resources` request field
/// (never through the free-form `scopes` list), and every wire view splits
/// them back out ([`TokenRecord::plain_scopes`] / [`TokenRecord::allowed_resources`]).
pub const RESOURCE_ALLOW_PREFIX: &str = "resource:";

/// Canonical `resource:<uuid>` scope entry for one allow-listed resource id.
#[must_use]
pub fn resource_scope_entry(id: Uuid) -> String {
    format!("{RESOURCE_ALLOW_PREFIX}{id}")
}

/// The resource id of a `resource:<uuid>` scope entry, `None` for anything
/// else (including malformed payloads: an unparseable entry restricts
/// nothing it names and is dropped by the splitter, fail-closed at the
/// handler validation step that produces entries in the first place).
#[must_use]
pub fn resource_scope_id(entry: &str) -> Option<Uuid> {
    Uuid::parse_str(entry.strip_prefix(RESOURCE_ALLOW_PREFIX)?).ok()
}

// ---------------------------------------------------------------------------
// The bearer-token scope vocabulary (the single source of truth).
//
// Everything scope-related derives from this section:
//
// - `authn::handlers` validates every PAT mint against [`MINTABLE_SCOPES`],
//   resolving [`SCOPE_ALIASES`] first;
// - the RFC 9728 protected-resource metadata advertises exactly
//   [`MINTABLE_SCOPES`] as `scopes_supported` (through
//   `crate::authn::MINTABLE_SCOPES`), which keeps the discovery document
//   honest now that the `authn::scope_contract` test module proves every
//   `require_scope` literal in the server is mintable and mapped here;
// - [`scope_pair`] maps every catalog name onto the `(resource_type,
//   action)` pair it stands for in the authorization engine, so allow-list
//   intersection understands what a restricted credential means.
//
// Names follow Coder's `resource:action` convention wherever a compatible
// name exists (for example `audit_log:read`, the verb the audit handlers
// actually require). The handler catalog previously advertised `audit:read`,
// which no handler accepts; that name survives only as a mint-time alias.
// ---------------------------------------------------------------------------

/// Everything-scope credential: browser sessions and deployment owners.
pub const SCOPE_ALL: &str = "libredev:all";
/// Read-side verb: passes every `require_scope("read")` gate.
pub const SCOPE_READ: &str = "read";
/// Generic mutation verb for single-setting surfaces that gate on plain
/// `update` (agent firewall publish, workspace port-sharing policy,
/// workspace-scoped apps, devcontainer control). Maps to `(*, update)`,
/// exactly like [`SCOPE_READ`] maps to `(*, read)`; the RBAC engine still
/// decides per resource type.
pub const SCOPE_UPDATE: &str = "update";
/// Deployment-wide reads (site-scoped `deployment` pseudo-resource:
/// quiet hours and the other deployment settings rows). The scheduling
/// lane reads currently gate on the generic [`SCOPE_READ`] plus
/// deployment RBAC; this narrow name is the mintable literal its owner
/// switches to (see `reports/scheduling-authorization-lane.md`).
pub const SCOPE_DEPLOYMENT_READ: &str = "deployment:read";
/// Deployment-wide writes (site-scoped `deployment` pseudo-resource).
/// Mintable now so the scheduling lane can replace its temporary
/// `libredev:all` quiet-hours requirement with this narrow literal;
/// until then no handler requires it (the scope-contract test only
/// proves required names mintable, and this catalog test proves every
/// advertised name is mapped).
pub const SCOPE_DEPLOYMENT_UPDATE: &str = "deployment:update";
/// Read runtime IdP-sync settings at the authorized deployment or
/// organization scope. Later API slices pair this literal with an RBAC
/// `read` check on `idpsync_settings`.
pub const SCOPE_IDPSYNC_SETTINGS_READ: &str = "idpsync_settings:read";
/// Update runtime IdP-sync settings at the authorized deployment or
/// organization scope. Role-mapping changes additionally require separate
/// `assign_org_role` `update` authority for every changed row; this scope
/// does not silently widen that delegation ceiling.
pub const SCOPE_IDPSYNC_SETTINGS_UPDATE: &str = "idpsync_settings:update";
/// Create workspaces.
pub const SCOPE_WORKSPACE_CREATE: &str = "workspace:create";
/// Mutate workspaces (including their schedules, apps, and sharing rows).
pub const SCOPE_WORKSPACE_UPDATE: &str = "workspace:update";
/// Start workspaces / builds.
pub const SCOPE_WORKSPACE_START: &str = "workspace:start";
/// Stop workspaces / builds.
pub const SCOPE_WORKSPACE_STOP: &str = "workspace:stop";
/// Template writes: create/update/archive templates, versions, and the
/// builder lanes. Also the documented compatibility alias for uploads
/// (see `templates::handlers::require_file_create`).
pub const SCOPE_TEMPLATE_MANAGE: &str = "template:manage";
/// Create files (`POST /files`). Deliberately distinct from
/// [`SCOPE_TEMPLATE_MANAGE`]: uploads persist up to 64 MiB of attacker-
/// chosen content, so read-only and unrelated credentials must not be
/// able to reach storage.
pub const SCOPE_FILE_CREATE: &str = "file:create";
/// User management mutations.
pub const SCOPE_USER_MANAGE: &str = "user:manage";
/// API-token (PAT) management.
pub const SCOPE_TOKEN_MANAGE: &str = "token:manage";
/// Audit-log reads. This is the canonical, Coder-compatible name the audit
/// handlers require.
pub const SCOPE_AUDIT_LOG_READ: &str = "audit_log:read";
/// Connect to workspace ports (the pre-mesh connection plane).
pub const SCOPE_CONNECTION_USE: &str = "connection:use";
/// Provisioner daemon plane (job claim/heartbeat under a daemon key).
pub const SCOPE_PROVISIONER_DAEMON: &str = "provisioner:daemon";
/// `OAuth2` client registry management.
pub const SCOPE_OAUTH2_APP_MANAGE: &str = "oauth2_app:manage";
/// Organization management (create/update/delete on `organization`
/// resources). The coarse name the organization CRUD handlers require;
/// organization membership, in-org role assignment, and group management
/// stay on their own resources.
pub const SCOPE_ORGANIZATION_MANAGE: &str = "organization:manage";
/// Self-service reads (the coarse verb behind the `read_personal` RBAC
/// action). Mintable now so self-service lanes can require it explicitly;
/// maps to `(*, read_personal)`, exactly like [`SCOPE_READ`] maps to
/// `(*, read)`, and the RBAC engine still decides per resource type.
pub const SCOPE_READ_PERSONAL: &str = "read_personal";
/// Self-service mutations (the coarse verb behind the `update_personal`
/// RBAC action). Maps to `(*, update_personal)`.
pub const SCOPE_UPDATE_PERSONAL: &str = "update_personal";
/// Create coder-agents resources (chats, providers, MCP servers, skills,
/// and chat attachments). The vertical's create gate additionally refuses
/// any credential carrying a concrete resource allow-list: a brand-new
/// UUID can never pre-exist in that list, so creation-time PATs fail
/// closed (the create-file safeguard, plan §3.3).
pub const SCOPE_CODER_AGENTS_CREATE: &str = "coder_agents:create";
/// Invoke coder-agents runtimes: chat runs, provider completions, and MCP
/// tool calls. Kept narrow so a read-only credential can never spend
/// models or call tools.
pub const SCOPE_CODER_AGENTS_RUN: &str = "coder_agents:run";
/// Read coder-agents credential metadata (provider/MCP `configured`,
/// labels, rotation status). Never plaintext, and the vertical never
/// grants it through a peer ACL.
pub const SCOPE_CODER_AGENTS_READ_SECRET: &str = "coder_agents:read_secret";

/// The pre-canonical audit scope name. It was advertised by the old
/// catalog but no handler ever required it (the audit lane requires
/// [`SCOPE_AUDIT_LOG_READ`]), so it survives only as a mint-time alias:
/// requests naming it mint a canonical `audit_log:read` token, and
/// already-stored tokens keep mapping to `(audit_log, read)` through
/// [`scope_pair`].
pub const SCOPE_LEGACY_AUDIT_READ: &str = "audit:read";

/// Mint-time aliases: `(accepted request name, stored canonical name)`.
/// Aliases are deliberately absent from [`MINTABLE_SCOPES`] so discovery
/// documents advertise only names the resource server honors. Stored
/// legacy names are never rewritten in place (no migration); they stay
/// valid through [`scope_pair`], and deriving from them re-canonicalizes
/// (see `authn::handlers::create_pat`).
pub const SCOPE_ALIASES: &[(&str, &str)] = &[(SCOPE_LEGACY_AUDIT_READ, SCOPE_AUDIT_LOG_READ)];

/// The mintable scope catalog for this deployment's bearer tokens. Also
/// the authoritative `scopes_supported` vocabulary the RFC 9728
/// protected-resource metadata advertises.
pub const MINTABLE_SCOPES: &[&str] = &[
    SCOPE_ALL,
    SCOPE_READ,
    SCOPE_UPDATE,
    SCOPE_DEPLOYMENT_READ,
    SCOPE_DEPLOYMENT_UPDATE,
    SCOPE_IDPSYNC_SETTINGS_READ,
    SCOPE_IDPSYNC_SETTINGS_UPDATE,
    SCOPE_WORKSPACE_CREATE,
    SCOPE_WORKSPACE_UPDATE,
    SCOPE_WORKSPACE_START,
    SCOPE_WORKSPACE_STOP,
    SCOPE_TEMPLATE_MANAGE,
    SCOPE_FILE_CREATE,
    SCOPE_USER_MANAGE,
    SCOPE_TOKEN_MANAGE,
    SCOPE_AUDIT_LOG_READ,
    SCOPE_CONNECTION_USE,
    SCOPE_PROVISIONER_DAEMON,
    SCOPE_OAUTH2_APP_MANAGE,
    SCOPE_ORGANIZATION_MANAGE,
    SCOPE_READ_PERSONAL,
    SCOPE_UPDATE_PERSONAL,
    SCOPE_CODER_AGENTS_CREATE,
    SCOPE_CODER_AGENTS_RUN,
    SCOPE_CODER_AGENTS_READ_SECRET,
];

/// Resolve a requested scope name to the canonical name it mints as.
/// Unknown names pass through unchanged; mint validation rejects anything
/// that is not in [`MINTABLE_SCOPES`] *after* alias resolution, so a
/// caller can never store a name this function invented.
#[must_use]
pub fn canonical_scope(name: &str) -> &str {
    SCOPE_ALIASES
        .iter()
        .find(|(alias, _)| *alias == name)
        .map_or(name, |(_, canonical)| *canonical)
}

/// Honest one-line description of what each canonical catalog name stands
/// for, summarised from the scope documentation above and enforced by
/// [`scope_pair`]: it never promises authority the engine mapping does not
/// grant. Every [`MINTABLE_SCOPES`] entry carries one (the module test
/// proves total coverage); aliases and `resource:<uuid>` entries have none
/// because the public catalog never lists them.
fn scope_description(name: &str) -> &'static str {
    match name {
        SCOPE_ALL => {
            "Everything scope: every action on every resource. Prefer the narrowest scope that fits."
        }
        SCOPE_READ => "Read-side verb: passes every read gate; RBAC still decides per resource.",
        SCOPE_UPDATE => "Generic mutation verb for single-setting surfaces gated on update.",
        SCOPE_DEPLOYMENT_READ => {
            "Deployment-wide settings reads (site-scoped deployment pseudo-resource)."
        }
        SCOPE_DEPLOYMENT_UPDATE => {
            "Deployment-wide settings writes (site-scoped deployment pseudo-resource)."
        }
        SCOPE_IDPSYNC_SETTINGS_READ => {
            "Read runtime IdP-sync settings and administrative claim discovery at the authorized site or organization scope."
        }
        SCOPE_IDPSYNC_SETTINGS_UPDATE => {
            "Update runtime IdP-sync settings; role-mapping changes still require separate assign_org_role update authority."
        }
        SCOPE_WORKSPACE_CREATE => "Create workspaces.",
        SCOPE_WORKSPACE_UPDATE => {
            "Mutate workspaces, including their schedules, apps, and sharing rows."
        }
        SCOPE_WORKSPACE_START => "Start workspaces and builds.",
        SCOPE_WORKSPACE_STOP => "Stop workspaces and builds.",
        SCOPE_TEMPLATE_MANAGE => {
            "Create, update, and archive templates and versions (builder lanes included); also reads uploaded files."
        }
        SCOPE_FILE_CREATE => "Create files (POST /files uploads).",
        SCOPE_USER_MANAGE => "User management mutations.",
        SCOPE_TOKEN_MANAGE => "API-token (PAT) management.",
        SCOPE_AUDIT_LOG_READ => "Audit-log reads.",
        SCOPE_CONNECTION_USE => "Connect to workspace ports (the pre-mesh connection plane).",
        SCOPE_PROVISIONER_DAEMON => {
            "Provisioner daemon plane: job claim/heartbeat under a daemon key."
        }
        SCOPE_OAUTH2_APP_MANAGE => "OAuth2 client registry management.",
        SCOPE_ORGANIZATION_MANAGE => "Organization create/update/delete.",
        SCOPE_READ_PERSONAL => "Self-service reads.",
        SCOPE_UPDATE_PERSONAL => "Self-service mutations.",
        SCOPE_CODER_AGENTS_CREATE => {
            "Create coder-agents resources (chats, providers, MCP servers, skills, attachments)."
        }
        SCOPE_CODER_AGENTS_RUN => {
            "Invoke coder-agents runtimes: chat runs, provider completions, MCP tool calls."
        }
        SCOPE_CODER_AGENTS_READ_SECRET => {
            "Read coder-agents credential metadata (never plaintext secrets)."
        }
        other => unreachable!("every mintable scope has an honest description: {other}"),
    }
}

/// Public projection of the mintable catalog for `GET /auth/scopes`:
/// exactly [`MINTABLE_SCOPES`] in catalog order, each entry paired with
/// its [`scope_description`]. Aliases are absent from the catalog by
/// construction and `resource:<uuid>` allow-list entries are mint input
/// material, never vocabulary, so neither can appear here.
#[must_use]
pub fn scope_catalog() -> Vec<libredev_types::auth::ScopeCatalogEntry> {
    MINTABLE_SCOPES
        .iter()
        .map(|name| libredev_types::auth::ScopeCatalogEntry {
            name: (*name).to_owned(),
            description: scope_description(name).to_owned(),
        })
        .collect()
}

impl TokenRecord {
    /// Scope names with the resource allow-list entries filtered out.
    #[must_use]
    pub fn plain_scopes(&self) -> Vec<String> {
        self.scopes
            .iter()
            .filter(|scope| !scope.starts_with(RESOURCE_ALLOW_PREFIX))
            .cloned()
            .collect()
    }

    /// The resource-id allow-list carried in `scopes` (empty = unrestricted).
    #[must_use]
    pub fn allowed_resources(&self) -> Vec<Uuid> {
        self.scopes
            .iter()
            .filter_map(|scope| resource_scope_id(scope))
            .collect()
    }

    /// The authorization-engine intersection scope for requests made with
    /// this credential ([`crate::authorization::engine`] applies it over the
    /// role decision on every check).
    ///
    /// Centralized plain-scope intersection (scope audit): for PATs the
    /// derived scope is attached whenever the credential restricts anything
    /// at all — a plain scope list narrower than [`SCOPE_ALL`] constrains
    /// the action side (a `read` token never reaches a mutation, an empty
    /// list reaches nothing), and `resource:<uuid>` entries further pin
    /// concrete resource ids. `None` — role authority alone decides — is
    /// reserved for credentials that carry neither restriction: browser
    /// sessions and full-scope owner PATs (`libredev:all`, no allow-list),
    /// preserving the intended full-scope owner posture. Non-PAT kinds
    /// (sessions, OAuth app tokens, provisioner keys) keep the legacy
    /// behavior of intersecting only when they carry a resource allow-list.
    #[must_use]
    pub fn authorization_scope(&self) -> Option<crate::authorization::model::Scope> {
        let resources = self.allowed_resources();
        let full = self
            .plain_scopes()
            .iter()
            .any(|scope| canonical_scope(scope) == SCOPE_ALL);
        if resources.is_empty() && (full || self.kind != TokenKind::Pat) {
            return None;
        }
        Some(self.derived_authorization_scope(format!("pat:{}", self.id)))
    }

    /// Scope intersection for a non-interactive principal. Unlike the
    /// unrestricted-PAT path, plain scope names always constrain the
    /// authorization engine: an empty scope list grants no actions, and a
    /// resource allow-list further pins concrete resource ids. (Machine
    /// principals authenticate through PAT rows only — see
    /// [`super::middleware::require_session`] — so this agrees with the
    /// centralized [`Self::authorization_scope`] derivation apart from the
    /// log name.)
    #[must_use]
    pub fn service_account_authorization_scope(&self) -> crate::authorization::model::Scope {
        self.derived_authorization_scope(format!("service-account:{}", self.id))
    }

    /// The shared derivation: `allow` mirrors the token's scope names onto
    /// `(resource_type, action)` pairs (plus documented companions, see
    /// [`scope_pairs`]) and the id side pins the allow-list (`any_resource`
    /// when there is none).
    fn derived_authorization_scope(&self, name: String) -> crate::authorization::model::Scope {
        use crate::authorization::model::Scope;
        let resources = self.allowed_resources();
        let allow = self
            .plain_scopes()
            .iter()
            .flat_map(|scope| scope_pairs(scope))
            .collect::<Vec<_>>();
        Scope {
            name,
            allow,
            any_resource: resources.is_empty(),
            resources,
        }
    }
}

/// Engine `(resource_type, action)` pairs a scope name stands for: its
/// primary [`scope_pair`] plus documented companions. `template:manage`
/// additionally covers reading `file` rows — the upload alias the templates
/// lane ships (`POST /files` accepts it alongside `file:create`, and the
/// upload → create-version flow reads back the just-uploaded file before
/// any template links it). Reads of others' files remain gated by role
/// grants and file ACLs; the companion grants no file writes.
pub(crate) fn scope_pairs(name: &str) -> Vec<(String, String)> {
    let mut pairs: Vec<(String, String)> = scope_pair(name).into_iter().collect();
    if canonical_scope(name) == SCOPE_TEMPLATE_MANAGE {
        pairs.push(("file".to_owned(), "read".to_owned()));
    }
    pairs
}

/// Maps a wire scope name onto the `(resource_type, action)` pair it covers
/// in the authorization model. Unknown names map to `None`: an allow-listed
/// token grants nothing beyond the pairs it is known to stand for. Every
/// [`MINTABLE_SCOPES`] entry maps (the `authn::scope_contract` test enforces
/// it), and so does every [`SCOPE_ALIASES`] key plus any legacy name that
/// was stored before it became an alias — existing credentials must keep
/// the intersection semantics they were minted with.
pub(crate) fn scope_pair(name: &str) -> Option<(String, String)> {
    use crate::authorization::model::resources;
    let pair: (&str, &str) = match name {
        "libredev:all" => ("*", "*"),
        "read" => ("*", "read"),
        "update" => ("*", "update"),
        // Site-scoped `deployment` pseudo-resource (no concrete ids): the
        // scheduling lane's quiet-hours surface evaluates these pairs with
        // `id == None` and separately fail-closes allow-listed credentials.
        "deployment:read" => ("deployment", "read"),
        "deployment:update" => ("deployment", "update"),
        SCOPE_IDPSYNC_SETTINGS_READ => (resources::IDPSYNC_SETTINGS, "read"),
        SCOPE_IDPSYNC_SETTINGS_UPDATE => (resources::IDPSYNC_SETTINGS, "update"),
        "workspace:create" => (resources::WORKSPACE, "create"),
        "workspace:update" => (resources::WORKSPACE, "update"),
        "workspace:start" => (resources::WORKSPACE, "start"),
        "workspace:stop" => (resources::WORKSPACE, "stop"),
        "template:manage" => (resources::TEMPLATE, "*"),
        // The upload verb of the `files` rows. The resource name matches
        // `templates::handlers::FILE_RESOURCE`, the type reads authorize
        // against.
        "file:create" => ("file", "create"),
        "user:manage" => (resources::USER, "*"),
        "token:manage" => (resources::API_TOKEN, "*"),
        // `audit:read` is the legacy alias of `audit_log:read`: tokens
        // stored before the catalog fix keep their exact intersection
        // behavior (identical bodies are deliberate).
        "audit_log:read" | "audit:read" => (resources::AUDIT_LOG, "read"),
        "connection:use" => (resources::WORKSPACE, "connect"),
        "provisioner:daemon" => (resources::PROVISIONER_JOB, "*"),
        "oauth2_app:manage" => (resources::OAUTH2_APP, "*"),
        "organization:manage" => (resources::ORGANIZATION, "*"),
        // The self-service verbs ride the engine's personal-action variants
        // (see `authorization::model::Action`); the self-service route lane
        // evaluates them against the concrete self-service resources.
        "read_personal" => ("*", "read_personal"),
        "update_personal" => ("*", "update_personal"),
        // Coder-agents vertical (plan §3.3): one capability per verb, each
        // covering every vertical resource type. Wildcard pairs answer only
        // against concrete row ids (like `read_personal`), so a create
        // check carrying a fresh UUID passes just when the credential has
        // no resource allow-list — a concrete allow-list pins the pair to
        // listed ids and creation fails closed (the create-file pattern).
        SCOPE_CODER_AGENTS_CREATE => ("*", "create"),
        SCOPE_CODER_AGENTS_RUN => ("*", "run"),
        SCOPE_CODER_AGENTS_READ_SECRET => ("*", "read_secret"),
        _ => return None,
    };
    Some((pair.0.to_owned(), pair.1.to_owned()))
}

#[derive(Clone)]
pub struct NewToken {
    pub user_id: Uuid,
    pub kind: TokenKind,
    pub hashed_secret: String,
    pub scopes: Vec<String>,
    pub name: String,
    pub lifetime_secs: i64,
    pub absolute_lifetime_secs: Option<i64>,
    pub auth_method: AuthMethod,
    pub amr: Amr,
    pub pending_mfa: bool,
    pub csrf_token: Option<String>,
}

fn redacted_option<T>(value: Option<&T>) -> Option<&'static str> {
    value.map(|_| "<redacted>")
}

impl fmt::Debug for UserRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UserRecord")
            .field("id", &self.id)
            .field("email", &self.email)
            .field("username", &self.username)
            .field("hashed_password", &"<redacted>")
            .field("login_type", &self.login_type)
            .field("role", &self.role)
            .field("status", &self.status)
            .field("created_at", &self.created_at)
            .field("hashed_otp", &redacted_option(self.hashed_otp.as_ref()))
            .field("otp_expires_at", &self.otp_expires_at)
            .finish()
    }
}

impl fmt::Debug for TokenRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TokenRecord")
            .field("id", &self.id)
            .field("user_id", &self.user_id)
            .field("kind", &self.kind)
            .field("hashed_secret", &"<redacted>")
            .field("scopes", &self.scopes)
            .field("name", &self.name)
            .field("created_at", &self.created_at)
            .field("lifetime_secs", &self.lifetime_secs)
            .field("last_used_at", &self.last_used_at)
            .field("last_used_ip", &self.last_used_ip)
            .field("expires_at", &self.expires_at)
            .field("absolute_expires_at", &self.absolute_expires_at)
            .field("auth_method", &self.auth_method)
            .field("amr", &self.amr)
            .field("revoked_at", &self.revoked_at)
            .field("csrf_token", &redacted_option(self.csrf_token.as_ref()))
            .field("pending_mfa", &self.pending_mfa)
            .finish()
    }
}

impl fmt::Debug for NewToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NewToken")
            .field("user_id", &self.user_id)
            .field("kind", &self.kind)
            .field("hashed_secret", &"<redacted>")
            .field("scopes", &self.scopes)
            .field("name", &self.name)
            .field("lifetime_secs", &self.lifetime_secs)
            .field("absolute_lifetime_secs", &self.absolute_lifetime_secs)
            .field("auth_method", &self.auth_method)
            .field("amr", &self.amr)
            .field("pending_mfa", &self.pending_mfa)
            .field("csrf_token", &redacted_option(self.csrf_token.as_ref()))
            .finish()
    }
}

#[async_trait]
#[allow(clippy::missing_errors_doc)]
pub trait AuthStore: Send + Sync {
    /// Count live accounts eligible for first-owner provisioning. Seeded
    /// `is_system` machine actors are not accounts and must not affect the
    /// result; durable stores implement this with `NOT is_system`.
    async fn count_users(&self) -> Result<u64, StoreError>;
    async fn create_user(
        &self,
        email: &str,
        username: &str,
        hashed_password: &str,
        role: Role,
    ) -> Result<UserRecord, StoreError>;
    /// Ensure an in-memory credential record exists for a machine principal
    /// whose durable `users` row was just committed. Durable stores can use
    /// the default lookup because they read the same row; memory-only test
    /// and development stores override this to insert the corresponding
    /// `login_type=none` record.
    async fn create_service_account(
        &self,
        id: Uuid,
        _username: &str,
        _role: Role,
        _status: UserStatus,
    ) -> Result<UserRecord, StoreError> {
        self.find_user_by_id(id).await?.ok_or_else(|| {
            StoreError::Internal("service account credential record is unavailable".to_owned())
        })
    }
    /// Create the initial owner only if the store is still empty.
    ///
    /// Implementations must perform the emptiness check and insertion as one
    /// atomic operation. Durable stores need a transaction or conditional
    /// insert that remains atomic across processes.
    async fn create_first_owner(
        &self,
        email: &str,
        username: &str,
        hashed_password: &str,
    ) -> Result<UserRecord, StoreError>;
    async fn find_user_by_email(&self, email: &str) -> Result<Option<UserRecord>, StoreError>;
    async fn find_user_by_id(&self, id: Uuid) -> Result<Option<UserRecord>, StoreError>;
    /// Username lookup for the fleet token surface's `{user}` parameter
    /// (usernames are case-sensitive as stored by [`Self::create_user`],
    /// which trims).
    async fn find_user_by_username(&self, username: &str)
    -> Result<Option<UserRecord>, StoreError>;
    async fn reactivate_user(&self, user_id: Uuid) -> Result<(), StoreError>;
    /// Record real account activity on `users.last_seen_at` (the
    /// dormancy sweeper's cutoff source). Durable stores write the row;
    /// the in-memory credential projection tracks it beside the record.
    /// Call sites: successful session issuance ([`super::service::AuthService::issue_session`]),
    /// the hourly authenticated touch in [`super::middleware::require_session`],
    /// and sign-in reactivation ([`Self::reactivate_user`], which refreshes
    /// the timestamp as part of the same write).
    async fn mark_user_seen(&self, user_id: Uuid, seen_at: DateTime<Utc>)
    -> Result<(), StoreError>;
    /// Synchronize a lifecycle status into memory-only credential state.
    /// Durable stores read the users row and need no additional write.
    async fn set_user_status(&self, _user_id: Uuid, _status: UserStatus) -> Result<(), StoreError> {
        Ok(())
    }
    /// Remove a memory-only principal after its durable tombstone commits.
    /// Durable stores keep the soft-deleted row and need no action here.
    async fn delete_user(&self, _user_id: Uuid) -> Result<(), StoreError> {
        Ok(())
    }
    async fn set_password(&self, user_id: Uuid, hashed_password: &str) -> Result<(), StoreError>;
    async fn set_one_time_passcode(
        &self,
        user_id: Uuid,
        hashed_otp: &str,
        expires_at: DateTime<Utc>,
    ) -> Result<(), StoreError>;
    /// Consume a passcode, replace the password, and revoke sessions as one
    /// store operation. The expected hash binds this operation to the snapshot
    /// verified by the handler, so a concurrent redemption cannot both win.
    ///
    /// Durable stores must override this with a transaction or conditional
    /// update. The compatibility default fails closed rather than pretending
    /// that separate calls are atomic.
    async fn consume_one_time_passcode(
        &self,
        _user_id: Uuid,
        _expected_hashed_otp: &str,
        _hashed_password: &str,
        _now: DateTime<Utc>,
    ) -> Result<bool, StoreError> {
        Err(StoreError::Internal(
            "atomic one-time passcode redemption is not supported".to_owned(),
        ))
    }
    async fn create_token(&self, id: &str, row: NewToken) -> Result<TokenRecord, StoreError>;
    async fn find_token_by_id(&self, id: &str) -> Result<Option<TokenRecord>, StoreError>;

    /// Downcast support for the durable store's re-hash verification path
    /// (see `middleware::require_session`). Implementors return `self`;
    /// consumers must `downcast_ref` against the concrete store and fall
    /// back to the service hasher when it misses.
    fn as_any(&self) -> &dyn std::any::Any;
    async fn touch_token(
        &self,
        id: &str,
        last_used_at: Option<DateTime<Utc>>,
        last_used_ip: Option<String>,
        expires_at: Option<DateTime<Utc>>,
    ) -> Result<(), StoreError>;
    async fn revoke_token(&self, id: &str) -> Result<(), StoreError>;
    async fn revoke_all_for_user(&self, user_id: Uuid) -> Result<u64, StoreError>;
    async fn list_tokens_for_user(&self, user_id: Uuid) -> Result<Vec<TokenRecord>, StoreError>;
    /// Every token row, newest first (the fleet token surface's
    /// `include_all` listing; callers filter by kind and authorization).
    async fn list_all_tokens(&self) -> Result<Vec<TokenRecord>, StoreError>;
}

#[derive(Default)]
pub struct InMemoryAuthStore {
    inner: std::sync::Mutex<Inner>,
}

#[derive(Default)]
struct Inner {
    users: HashMap<Uuid, UserRecord>,
    /// Real-activity timestamps mirrored from the durable
    /// `users.last_seen_at` column contract. `UserRecord` intentionally
    /// stays the credential projection; the in-memory store keeps this
    /// storage-only map beside it so `mark_user_seen` semantics (including
    /// the sweeper's cutoff reads) reproduce without widening the record.
    last_seen: HashMap<Uuid, DateTime<Utc>>,
    /// Ids of seeded system actors. `UserRecord` intentionally stays the
    /// credential projection; the in-memory store keeps this storage-only
    /// marker beside it so it can reproduce the durable `NOT is_system`
    /// first-owner predicate without changing every record constructor.
    system_users: HashSet<Uuid>,
    by_email: HashMap<String, Uuid>,
    tokens: HashMap<String, TokenRecord>,
}

fn insert_user(
    inner: &mut Inner,
    email: &str,
    username: &str,
    hashed_password: &str,
    role: Role,
) -> Result<UserRecord, StoreError> {
    let email = email.trim().to_lowercase();
    if inner.by_email.contains_key(&email) {
        return Err(StoreError::Conflict("email already exists".to_owned()));
    }
    let user = UserRecord {
        id: Uuid::now_v7(),
        email: email.clone(),
        username: username.trim().to_owned(),
        hashed_password: hashed_password.to_owned(),
        login_type: AuthMethod::Password,
        role,
        status: UserStatus::Active,
        created_at: Utc::now(),
        hashed_otp: None,
        otp_expires_at: None,
    };
    inner.users.insert(user.id, user.clone());
    inner.by_email.insert(email, user.id);
    Ok(user)
}

impl std::fmt::Debug for InMemoryAuthStore {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("InMemoryAuthStore")
    }
}

impl InMemoryAuthStore {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    async fn insert_machine_user(
        &self,
        id: Uuid,
        username: &str,
        role: Role,
        status: UserStatus,
        system: bool,
    ) -> Result<UserRecord, StoreError> {
        let mut inner = self.inner.lock().expect("store lock");
        let existing = inner.users.get(&id).cloned();
        if let Some(existing) = existing {
            if existing.login_type == AuthMethod::None {
                if system {
                    inner.system_users.insert(id);
                }
                return Ok(existing);
            }
            return Err(StoreError::Conflict(
                "user id already belongs to an interactive account".to_owned(),
            ));
        }
        let username = username.trim().to_owned();
        if inner
            .users
            .values()
            .any(|user| user.username.eq_ignore_ascii_case(&username))
        {
            return Err(StoreError::Conflict("username already exists".to_owned()));
        }
        let user = UserRecord {
            id,
            email: String::new(),
            username,
            hashed_password: String::new(),
            login_type: AuthMethod::None,
            role,
            status,
            created_at: Utc::now(),
            hashed_otp: None,
            otp_expires_at: None,
        };
        inner.users.insert(id, user.clone());
        if system {
            inner.system_users.insert(id);
        }
        Ok(user)
    }

    /// Seed a development/test system actor. Like durable `is_system` rows,
    /// it remains visible to credential lookups but does not count as a real
    /// first user or block first-owner provisioning.
    pub async fn create_system_user(
        &self,
        id: Uuid,
        username: &str,
        role: Role,
        status: UserStatus,
    ) -> Result<UserRecord, StoreError> {
        self.insert_machine_user(id, username, role, status, true)
            .await
    }

    /// The stored real-activity timestamp for `user_id` (the in-memory
    /// mirror of `users.last_seen_at`), `None` when never observed.
    #[must_use]
    pub fn last_seen_at(&self, user_id: Uuid) -> Option<DateTime<Utc>> {
        self.inner
            .lock()
            .expect("store lock")
            .last_seen
            .get(&user_id)
            .copied()
    }
}

#[async_trait]
impl AuthStore for InMemoryAuthStore {
    fn as_any(&self) -> &dyn std::any::Any {
        self
    }

    async fn count_users(&self) -> Result<u64, StoreError> {
        let inner = self.inner.lock().expect("store lock");
        let count = inner
            .users
            .keys()
            .filter(|id| !inner.system_users.contains(*id))
            .count();
        Ok(u64::try_from(count).unwrap_or(u64::MAX))
    }

    async fn create_user(
        &self,
        email: &str,
        username: &str,
        hashed_password: &str,
        role: Role,
    ) -> Result<UserRecord, StoreError> {
        let mut inner = self.inner.lock().expect("store lock");
        insert_user(&mut inner, email, username, hashed_password, role)
    }

    async fn create_service_account(
        &self,
        id: Uuid,
        username: &str,
        role: Role,
        status: UserStatus,
    ) -> Result<UserRecord, StoreError> {
        // The fixed prebuild identity is the durable seeded system actor.
        // Other non-interactive service accounts are ordinary accounts for
        // first-owner purposes and therefore remain countable.
        self.insert_machine_user(
            id,
            username,
            role,
            status,
            id == crate::prebuilds::PREBUILDS_SYSTEM_USER_ID,
        )
        .await
    }

    async fn create_first_owner(
        &self,
        email: &str,
        username: &str,
        hashed_password: &str,
    ) -> Result<UserRecord, StoreError> {
        let mut inner = self.inner.lock().expect("store lock");
        let has_first_user = inner
            .users
            .keys()
            .any(|id| !inner.system_users.contains(id));
        if has_first_user {
            return Err(StoreError::Conflict(
                "Initial setup is already complete.".to_owned(),
            ));
        }
        insert_user(&mut inner, email, username, hashed_password, Role::Owner)
    }

    async fn find_user_by_email(&self, email: &str) -> Result<Option<UserRecord>, StoreError> {
        let inner = self.inner.lock().expect("store lock");
        Ok(inner
            .by_email
            .get(&email.trim().to_lowercase())
            .and_then(|id| inner.users.get(id))
            .cloned())
    }

    async fn find_user_by_id(&self, id: Uuid) -> Result<Option<UserRecord>, StoreError> {
        Ok(self
            .inner
            .lock()
            .expect("store lock")
            .users
            .get(&id)
            .cloned())
    }

    async fn find_user_by_username(
        &self,
        username: &str,
    ) -> Result<Option<UserRecord>, StoreError> {
        let username = username.trim();
        Ok(self
            .inner
            .lock()
            .expect("store lock")
            .users
            .values()
            .find(|user| user.username == username)
            .cloned())
    }

    async fn reactivate_user(&self, user_id: Uuid) -> Result<(), StoreError> {
        let mut inner = self.inner.lock().expect("store lock");
        let user = inner
            .users
            .get_mut(&user_id)
            .ok_or_else(|| StoreError::Internal("user not found".to_owned()))?;
        if user.status == UserStatus::Dormant {
            user.status = UserStatus::Active;
        }
        // Sign-in reactivation is real activity: the durable contract
        // refreshes `users.last_seen_at` in the same write, so the mirror
        // does too (monotonic high-water mark, matching the durable
        // `GREATEST` semantics).
        let now = Utc::now();
        inner
            .last_seen
            .entry(user_id)
            .and_modify(|seen| *seen = (*seen).max(now))
            .or_insert(now);
        Ok(())
    }

    async fn mark_user_seen(
        &self,
        user_id: Uuid,
        seen_at: DateTime<Utc>,
    ) -> Result<(), StoreError> {
        let mut inner = self.inner.lock().expect("store lock");
        if !inner.users.contains_key(&user_id) {
            return Err(StoreError::Internal("user not found".to_owned()));
        }
        // Monotonic high-water mark: a lagging replica's older touch never
        // rewinds observed activity (same rule as the durable `GREATEST`).
        inner
            .last_seen
            .entry(user_id)
            .and_modify(|seen| *seen = (*seen).max(seen_at))
            .or_insert(seen_at);
        Ok(())
    }

    async fn set_user_status(&self, user_id: Uuid, status: UserStatus) -> Result<(), StoreError> {
        let mut inner = self.inner.lock().expect("store lock");
        let user = inner
            .users
            .get_mut(&user_id)
            .ok_or_else(|| StoreError::Internal("user not found".to_owned()))?;
        user.status = status;
        Ok(())
    }

    async fn delete_user(&self, user_id: Uuid) -> Result<(), StoreError> {
        let mut inner = self.inner.lock().expect("store lock");
        inner.users.remove(&user_id);
        inner.system_users.remove(&user_id);
        inner.last_seen.remove(&user_id);
        inner.by_email.retain(|_, id| *id != user_id);
        for token in inner.tokens.values_mut() {
            if token.user_id == user_id && token.revoked_at.is_none() {
                token.revoked_at = Some(Utc::now());
            }
        }
        Ok(())
    }

    async fn set_password(&self, user_id: Uuid, hashed_password: &str) -> Result<(), StoreError> {
        let mut inner = self.inner.lock().expect("store lock");
        let user = inner
            .users
            .get_mut(&user_id)
            .ok_or_else(|| StoreError::Internal("user not found".to_owned()))?;
        if user.login_type == AuthMethod::None {
            return Err(StoreError::Internal(
                "service accounts cannot have a password".to_owned(),
            ));
        }
        hashed_password.clone_into(&mut user.hashed_password);
        user.login_type = AuthMethod::Password;
        user.hashed_otp = None;
        user.otp_expires_at = None;
        Ok(())
    }

    async fn set_one_time_passcode(
        &self,
        user_id: Uuid,
        hashed_otp: &str,
        expires_at: DateTime<Utc>,
    ) -> Result<(), StoreError> {
        let mut inner = self.inner.lock().expect("store lock");
        let user = inner
            .users
            .get_mut(&user_id)
            .ok_or_else(|| StoreError::Internal("user not found".to_owned()))?;
        if user.login_type == AuthMethod::None {
            return Err(StoreError::Internal(
                "service accounts cannot use password reset".to_owned(),
            ));
        }
        user.hashed_otp = Some(hashed_otp.to_owned());
        user.otp_expires_at = Some(expires_at);
        Ok(())
    }

    async fn consume_one_time_passcode(
        &self,
        user_id: Uuid,
        expected_hashed_otp: &str,
        hashed_password: &str,
        now: DateTime<Utc>,
    ) -> Result<bool, StoreError> {
        let mut inner = self.inner.lock().expect("store lock");
        let valid = inner.users.get(&user_id).is_some_and(|user| {
            user.otp_expires_at.is_some_and(|expiry| expiry > now)
                && user.hashed_otp.as_deref().is_some_and(|current| {
                    bool::from(current.as_bytes().ct_eq(expected_hashed_otp.as_bytes()))
                })
        });
        if !valid {
            return Ok(false);
        }
        let user = inner
            .users
            .get_mut(&user_id)
            .ok_or_else(|| StoreError::Internal("user not found".to_owned()))?;
        if user.login_type == AuthMethod::None {
            return Ok(false);
        }
        hashed_password.clone_into(&mut user.hashed_password);
        user.login_type = AuthMethod::Password;
        user.hashed_otp = None;
        user.otp_expires_at = None;
        for token in inner.tokens.values_mut() {
            if token.user_id == user_id && token.revoked_at.is_none() {
                token.revoked_at = Some(now);
            }
        }
        Ok(true)
    }

    async fn create_token(&self, id: &str, row: NewToken) -> Result<TokenRecord, StoreError> {
        let mut inner = self.inner.lock().expect("store lock");
        if !inner.users.contains_key(&row.user_id) {
            return Err(StoreError::Internal("user not found".to_owned()));
        }
        if inner.tokens.contains_key(id) {
            return Err(StoreError::Conflict("token id already exists".to_owned()));
        }
        let now = Utc::now();
        let record = TokenRecord {
            id: id.to_owned(),
            user_id: row.user_id,
            kind: row.kind,
            hashed_secret: row.hashed_secret,
            scopes: row.scopes,
            name: row.name,
            created_at: now,
            lifetime_secs: row.lifetime_secs,
            last_used_at: None,
            last_used_ip: None,
            expires_at: now + chrono::Duration::seconds(row.lifetime_secs),
            absolute_expires_at: row
                .absolute_lifetime_secs
                .map(|seconds| now + chrono::Duration::seconds(seconds)),
            auth_method: row.auth_method,
            amr: row.amr,
            revoked_at: None,
            csrf_token: row.csrf_token,
            pending_mfa: row.pending_mfa,
        };
        inner.tokens.insert(record.id.clone(), record.clone());
        Ok(record)
    }

    async fn find_token_by_id(&self, id: &str) -> Result<Option<TokenRecord>, StoreError> {
        Ok(self
            .inner
            .lock()
            .expect("store lock")
            .tokens
            .get(id)
            .cloned())
    }

    async fn touch_token(
        &self,
        id: &str,
        last_used_at: Option<DateTime<Utc>>,
        last_used_ip: Option<String>,
        expires_at: Option<DateTime<Utc>>,
    ) -> Result<(), StoreError> {
        let mut inner = self.inner.lock().expect("store lock");
        if let Some(row) = inner.tokens.get_mut(id) {
            if let Some(used) = last_used_at {
                row.last_used_at = Some(used);
                row.last_used_ip = last_used_ip;
            }
            if let Some(expires) = expires_at {
                row.expires_at = expires;
            }
        }
        Ok(())
    }

    async fn revoke_token(&self, id: &str) -> Result<(), StoreError> {
        let mut inner = self.inner.lock().expect("store lock");
        if let Some(row) = inner.tokens.get_mut(id) {
            row.revoked_at = Some(Utc::now());
        }
        Ok(())
    }

    async fn revoke_all_for_user(&self, user_id: Uuid) -> Result<u64, StoreError> {
        let mut inner = self.inner.lock().expect("store lock");
        let mut count = 0u64;
        for row in inner.tokens.values_mut() {
            if row.user_id == user_id && row.revoked_at.is_none() {
                row.revoked_at = Some(Utc::now());
                count += 1;
            }
        }
        Ok(count)
    }

    async fn list_tokens_for_user(&self, user_id: Uuid) -> Result<Vec<TokenRecord>, StoreError> {
        let mut rows: Vec<TokenRecord> = self
            .inner
            .lock()
            .expect("store lock")
            .tokens
            .values()
            .filter(|row| row.user_id == user_id)
            .cloned()
            .collect();
        rows.sort_by_key(|row| std::cmp::Reverse(row.created_at));
        Ok(rows)
    }

    async fn list_all_tokens(&self) -> Result<Vec<TokenRecord>, StoreError> {
        let mut rows: Vec<TokenRecord> = self
            .inner
            .lock()
            .expect("store lock")
            .tokens
            .values()
            .cloned()
            .collect();
        rows.sort_by_key(|row| std::cmp::Reverse(row.created_at));
        Ok(rows)
    }
}

pub type StoreHandle = Arc<dyn AuthStore>;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::authn::tokens::mint;

    fn new_token(user_id: Uuid, kind: TokenKind, hashed_secret: String) -> NewToken {
        NewToken {
            user_id,
            kind,
            hashed_secret,
            scopes: vec!["libredev:all".to_owned()],
            name: "test".to_owned(),
            lifetime_secs: 60,
            absolute_lifetime_secs: (kind == TokenKind::Session).then_some(120),
            auth_method: AuthMethod::Password,
            amr: Amr::PWD,
            pending_mfa: false,
            csrf_token: (kind == TokenKind::Session).then(|| "csrf".to_owned()),
        }
    }

    #[tokio::test]
    async fn credential_crud_and_revoke_all() {
        let store = InMemoryAuthStore::new();
        let user = store
            .create_user("ops@example.com", "ops", "x", Role::Owner)
            .await
            .unwrap();
        assert_eq!(user.id.get_version(), Some(uuid::Version::SortRand));
        for kind in [TokenKind::Session, TokenKind::Pat] {
            let (id, secret, _) = mint(kind.token_type()).unwrap();
            store
                .create_token(&id, new_token(user.id, kind, secret))
                .await
                .unwrap();
        }
        assert_eq!(store.list_tokens_for_user(user.id).await.unwrap().len(), 2);
        assert_eq!(store.revoke_all_for_user(user.id).await.unwrap(), 2);
        assert!(
            store
                .list_tokens_for_user(user.id)
                .await
                .unwrap()
                .iter()
                .all(|row| row.revoked_at.is_some())
        );
    }

    #[test]
    fn amr_bits_compose() {
        let amr = Amr::PWD.union(Amr::MFA);
        assert!(amr.contains(Amr::PWD));
        assert!(amr.contains(Amr::MFA));
        assert!(!amr.contains(Amr::WEBAUTHN));
    }

    #[tokio::test]
    async fn mark_user_seen_tracks_monotonic_activity() {
        let store = InMemoryAuthStore::new();
        let user = store
            .create_user("ops@example.com", "ops", "x", Role::Member)
            .await
            .unwrap();
        assert_eq!(store.last_seen_at(user.id), None);
        let first = Utc::now() - chrono::Duration::hours(2);
        store.mark_user_seen(user.id, first).await.unwrap();
        assert_eq!(store.last_seen_at(user.id), Some(first));
        // A newer touch advances the high-water mark...
        let later = Utc::now();
        store.mark_user_seen(user.id, later).await.unwrap();
        assert_eq!(store.last_seen_at(user.id), Some(later));
        // ...and a lagging replica's older touch never rewinds it.
        store.mark_user_seen(user.id, first).await.unwrap();
        assert_eq!(store.last_seen_at(user.id), Some(later));
        // Unknown principals fail closed, like every other store write.
        store
            .mark_user_seen(Uuid::new_v4(), Utc::now())
            .await
            .expect_err("unknown user");
    }

    #[tokio::test]
    async fn reactivate_user_refreshes_last_seen_and_clears_dormancy() {
        let store = InMemoryAuthStore::new();
        let user = store
            .create_user("ops@example.com", "ops", "x", Role::Member)
            .await
            .unwrap();
        store
            .set_user_status(user.id, UserStatus::Dormant)
            .await
            .unwrap();
        let before = Utc::now();
        store.reactivate_user(user.id).await.unwrap();
        let revived = store.find_user_by_id(user.id).await.unwrap().unwrap();
        assert_eq!(revived.status, UserStatus::Active);
        let seen = store.last_seen_at(user.id).expect("sign-in marks activity");
        assert!(seen >= before);
        // Re-activation of an already-active account still counts as
        // activity and never demotes it.
        store.reactivate_user(user.id).await.unwrap();
        let refreshed = store.last_seen_at(user.id).expect("still tracked");
        assert!(refreshed >= seen);
        assert_eq!(
            store
                .find_user_by_id(user.id)
                .await
                .unwrap()
                .expect("still present")
                .status,
            UserStatus::Active
        );
    }

    fn record_with(scopes: Vec<String>) -> TokenRecord {
        record_kind_with(TokenKind::Pat, scopes)
    }

    fn record_kind_with(kind: TokenKind, scopes: Vec<String>) -> TokenRecord {
        TokenRecord {
            id: "tok123456789".to_owned(),
            user_id: Uuid::new_v4(),
            kind,
            hashed_secret: "v1:00000001:hash".to_owned(),
            scopes,
            name: "t".to_owned(),
            created_at: Utc::now(),
            lifetime_secs: 60,
            last_used_at: None,
            last_used_ip: None,
            expires_at: Utc::now() + chrono::Duration::seconds(60),
            absolute_expires_at: None,
            auth_method: AuthMethod::Token,
            amr: Amr::empty(),
            revoked_at: None,
            csrf_token: None,
            pending_mfa: false,
        }
    }

    #[test]
    fn allow_list_entries_round_trip_through_scopes() {
        let id = Uuid::new_v4();
        let entry = resource_scope_entry(id);
        assert_eq!(resource_scope_id(&entry), Some(id));
        assert_eq!(resource_scope_id("read"), None);
        assert_eq!(resource_scope_id("resource:not-a-uuid"), None);

        let record = record_with(vec!["read".to_owned(), entry.clone()]);
        assert_eq!(record.plain_scopes(), vec!["read".to_owned()]);
        assert_eq!(record.allowed_resources(), vec![id]);

        // An unparseable entry restricts nothing through the id side.
        let malformed = record_with(vec!["resource:zzz".to_owned()]);
        assert!(malformed.allowed_resources().is_empty());
    }

    #[test]
    fn unrestricted_credentials_carry_no_authorization_scope() {
        // The full-scope posture byte-for-byte: `libredev:all` with no
        // `resource:` entries means roles alone decide — browser sessions
        // and full-scope owner PATs keep working exactly as before.
        assert!(
            record_with(vec!["libredev:all".to_owned()])
                .authorization_scope()
                .is_none()
        );
        assert!(
            record_kind_with(TokenKind::Session, vec!["libredev:all".to_owned()])
                .authorization_scope()
                .is_none()
        );
        // The legacy non-PAT posture survives: narrow scopes on a
        // session/OAuth-app/provisioner-shaped row only intersect through
        // a resource allow-list.
        assert!(
            record_kind_with(TokenKind::Session, vec!["read".to_owned()])
                .authorization_scope()
                .is_none()
        );
    }

    #[test]
    fn pat_plain_scopes_centralize_the_action_intersection() {
        use crate::authorization::model::{Action, resources};
        let any = Uuid::new_v4();

        // A read-only PAT intersects roles on the action side even with
        // no resource allow-list: reads pass anywhere the roles allow,
        // every mutation denies — type-set questions included. This is the
        // audit finding fixed: owner roles no longer leak through a
        // read-only token.
        let read_only = record_with(vec!["read".to_owned()]);
        let scope = read_only.authorization_scope().expect("restricted");
        assert!(scope.any_resource);
        assert!(!scope.allow.is_empty());
        assert!(scope.permits(resources::WORKSPACE, Action::Read, Some(any)));
        assert!(scope.permits(resources::ORGANIZATION, Action::Read, None));
        assert!(!scope.permits(resources::WORKSPACE, Action::Delete, Some(any)));
        assert!(!scope.permits(resources::ORGANIZATION, Action::Create, None));
        assert!(!scope.permits(resources::ORGANIZATION, Action::Update, None));
        assert!(!scope.permits(resources::ORGANIZATION, Action::Delete, None));
        assert!(!scope.permits("deployment", Action::Update, None));

        // An empty scope list grants nothing (fail closed) — the machine
        // principal rule now holds for human PATs too.
        let empty = record_with(Vec::new());
        let scope = empty.authorization_scope().expect("restricted");
        assert!(scope.allow.is_empty());
        assert!(!scope.permits(resources::WORKSPACE, Action::Read, Some(any)));
        assert!(!scope.permits(resources::ORGANIZATION, Action::Read, None));

        // The personal verbs: `update_personal` covers the engine's
        // personal actions on any type the roles allow, but never the
        // ordinary admin verbs (and vice versa for `read_personal`).
        let personal = record_with(vec!["update_personal".to_owned()]);
        let scope = personal.authorization_scope().expect("restricted");
        assert!(scope.permits(resources::USER, Action::UpdatePersonal, Some(any)));
        assert!(scope.permits(resources::WORKSPACE, Action::UpdatePersonal, None));
        assert!(!scope.permits(resources::USER, Action::Update, Some(any)));
        assert!(!scope.permits(resources::USER, Action::ReadPersonal, Some(any)));
        let personal_read = record_with(vec!["read_personal".to_owned()]);
        let scope = personal_read.authorization_scope().expect("restricted");
        assert!(scope.permits(resources::USER, Action::ReadPersonal, Some(any)));
        assert!(!scope.permits(resources::USER, Action::Read, Some(any)));

        // The organization management verb covers the org verbs only.
        let orgs = record_with(vec![SCOPE_ORGANIZATION_MANAGE.to_owned()]);
        let scope = orgs.authorization_scope().expect("restricted");
        assert!(scope.permits(resources::ORGANIZATION, Action::Create, None));
        assert!(scope.permits(resources::ORGANIZATION, Action::Delete, None));
        assert!(!scope.permits(resources::WORKSPACE, Action::Update, Some(any)));
    }

    #[test]
    fn wildcard_scopes_cover_both_resources_allow_lists_pin_one() {
        use crate::authorization::model::{Action, resources};
        let resource_a = Uuid::new_v4();
        let resource_b = Uuid::new_v4();

        // Wildcard (allow-list-free) scope: both resources are reachable.
        let wildcard = record_with(vec!["read".to_owned()])
            .authorization_scope()
            .expect("restricted");
        assert!(wildcard.permits(resources::WORKSPACE, Action::Read, Some(resource_a)));
        assert!(wildcard.permits(resources::WORKSPACE, Action::Read, Some(resource_b)));

        // A resource-id allow-list pins exactly one: the full-scope action
        // side still matches anywhere, but only the listed id is
        // reachable, and unaddressed type-set questions (which would
        // authorize rows outside the list) deny.
        let pinned = record_with(vec![
            "libredev:all".to_owned(),
            resource_scope_entry(resource_a),
        ])
        .authorization_scope()
        .expect("restricted");
        assert!(!pinned.any_resource);
        assert!(pinned.permits(resources::WORKSPACE, Action::Read, Some(resource_a)));
        assert!(pinned.permits(resources::TEMPLATE, Action::Delete, Some(resource_a)));
        assert!(!pinned.permits(resources::WORKSPACE, Action::Read, Some(resource_b)));
        assert!(!pinned.permits(resources::ORGANIZATION, Action::Create, None));
    }

    #[test]
    fn restricted_tokens_derive_a_scope_intersecting_roles() {
        use crate::authorization::model::{Action, resources};
        let allowed = Uuid::new_v4();
        let record = record_with(vec!["read".to_owned(), resource_scope_entry(allowed)]);
        let scope = record.authorization_scope().expect("restricted");
        assert!(!scope.any_resource);
        assert_eq!(scope.resources, vec![allowed]);
        assert!(scope.permits(resources::WORKSPACE, Action::Read, Some(allowed)));
        assert!(!scope.permits(resources::WORKSPACE, Action::Delete, Some(allowed)));
        assert!(!scope.permits(resources::WORKSPACE, Action::Read, Some(Uuid::new_v4())));

        // `libredev:all` opens the action side to wildcards but never the ids.
        let all = record_with(vec![
            "libredev:all".to_owned(),
            resource_scope_entry(allowed),
        ]);
        let scope = all.authorization_scope().expect("restricted");
        assert!(scope.permits(resources::TEMPLATE, Action::Delete, Some(allowed)));
        assert!(!scope.permits(resources::TEMPLATE, Action::Delete, Some(Uuid::new_v4())));

        // Unknown scope names contribute no action pairs (fail closed).
        let unknown = record_with(vec![
            "bogus:scope".to_owned(),
            resource_scope_entry(allowed),
        ]);
        let scope = unknown.authorization_scope().expect("restricted");
        assert!(scope.allow.is_empty());
        assert!(!scope.permits(resources::WORKSPACE, Action::Read, Some(allowed)));
    }

    #[tokio::test]
    async fn username_lookup_and_all_tokens_listing() {
        let store = InMemoryAuthStore::new();
        let owner = store
            .create_user("ops@example.com", "ops", "x", Role::Owner)
            .await
            .unwrap();
        assert_eq!(
            store
                .find_user_by_username("ops")
                .await
                .unwrap()
                .unwrap()
                .id,
            owner.id
        );
        assert!(
            store
                .find_user_by_username("nobody")
                .await
                .unwrap()
                .is_none()
        );
        let (id, secret, _) = mint("pat").unwrap();
        store
            .create_token(&id, new_token(owner.id, TokenKind::Pat, secret))
            .await
            .unwrap();
        assert_eq!(store.list_all_tokens().await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn first_user_projection_ignores_system_actors_but_counts_service_accounts() {
        let store = InMemoryAuthStore::new();
        assert_eq!(store.count_users().await.expect("empty"), 0);

        store
            .create_system_user(
                Uuid::now_v7(),
                "seeded-system",
                Role::Member,
                UserStatus::Dormant,
            )
            .await
            .expect("system actor");
        store
            .create_service_account(
                crate::prebuilds::PREBUILDS_SYSTEM_USER_ID,
                "prebuilds",
                Role::Member,
                UserStatus::Dormant,
            )
            .await
            .expect("prebuild actor");
        assert_eq!(
            store.count_users().await.expect("system only"),
            0,
            "seeded machine actors are not first users"
        );

        store
            .create_first_owner("owner@example.com", "owner", "hash")
            .await
            .expect("first owner despite system actors");
        assert_eq!(store.count_users().await.expect("owner"), 1);
        assert!(
            store
                .create_first_owner("second@example.com", "second", "hash")
                .await
                .is_err(),
            "the atomic first-owner refusal remains in force"
        );

        let service_only = InMemoryAuthStore::new();
        service_only
            .create_service_account(
                Uuid::now_v7(),
                "ordinary-service",
                Role::Member,
                UserStatus::Active,
            )
            .await
            .expect("service account");
        assert_eq!(
            service_only.count_users().await.expect("service account"),
            1,
            "non-system machine principals still block first-owner setup"
        );
    }

    #[test]
    fn every_catalog_scope_maps_to_an_authorization_pair() {
        for scope in MINTABLE_SCOPES {
            assert!(
                scope_pair(scope).is_some(),
                "catalog scope `{scope}` has no engine mapping"
            );
            assert_eq!(
                canonical_scope(scope),
                *scope,
                "catalog entries are canonical"
            );
        }
        // No duplicates: the catalog is advertised verbatim as the RFC 9728
        // `scopes_supported` vocabulary.
        let unique: std::collections::HashSet<&str> = MINTABLE_SCOPES.iter().copied().collect();
        assert_eq!(unique.len(), MINTABLE_SCOPES.len());
    }

    #[test]
    fn scope_catalog_projection_is_the_exact_canonical_vocabulary() {
        // The public projection lists exactly the canonical catalog, in
        // catalog order — nothing added, nothing renamed, nothing dropped.
        let catalog = scope_catalog();
        let names: Vec<&str> = catalog.iter().map(|entry| entry.name.as_str()).collect();
        assert_eq!(names, MINTABLE_SCOPES.to_vec());

        // Aliases stay unadvertised (discovery answers only names the
        // resource server honors), while their canonical targets are listed.
        for (alias, canonical) in SCOPE_ALIASES {
            assert!(
                !names.contains(alias),
                "alias `{alias}` leaked into the catalog"
            );
            assert!(names.contains(canonical), "canonical `{canonical}` missing");
        }
        // `resource:<uuid>` allow-list entries are mint input material, not
        // vocabulary: neither the projected names nor their ids appear.
        for entry in &catalog {
            assert!(!entry.name.starts_with(RESOURCE_ALLOW_PREFIX));
            assert!(resource_scope_id(&entry.name).is_none());
        }

        // Honest descriptions: every entry carries a real sentence (never
        // empty, never a bare restatement of the name), and no two entries
        // share one description.
        for entry in &catalog {
            assert!(
                !entry.description.trim().is_empty(),
                "`{}` lacks a description",
                entry.name
            );
            assert_ne!(entry.description, entry.name);
        }
        let unique: std::collections::HashSet<&str> = catalog
            .iter()
            .map(|entry| entry.description.as_str())
            .collect();
        assert_eq!(
            unique.len(),
            catalog.len(),
            "descriptions must tell entries apart"
        );
    }

    #[test]
    fn coder_agents_scopes_map_to_their_verbs_and_pin_allow_lists() {
        use crate::authorization::model::{Action, resources};
        // One capability per verb, wildcard type across the vertical:
        // a chat-run credential never answers read, and the new verbs are
        // answered by nothing else in the catalog.
        assert_eq!(
            scope_pair(SCOPE_CODER_AGENTS_CREATE),
            Some(("*".to_owned(), "create".to_owned()))
        );
        assert_eq!(
            scope_pair(SCOPE_CODER_AGENTS_RUN),
            Some(("*".to_owned(), "run".to_owned()))
        );
        assert_eq!(
            scope_pair(SCOPE_CODER_AGENTS_READ_SECRET),
            Some(("*".to_owned(), "read_secret".to_owned()))
        );

        // Allow-list-free credential: every vertical row answers its verb,
        // other verbs deny, and the id-less creation question passes
        // (the create-time PAT veto lives in `coder_agents::rbac`).
        let run = record_with(vec![SCOPE_CODER_AGENTS_RUN.to_owned()]);
        let scope = run.authorization_scope().expect("restricted");
        let chat = Uuid::new_v4();
        let provider = Uuid::new_v4();
        assert!(scope.permits(resources::CODER_CHAT, Action::Run, Some(chat)));
        assert!(scope.permits(resources::AI_PROVIDER, Action::Run, Some(provider)));
        assert!(!scope.permits(resources::CODER_CHAT, Action::Read, Some(chat)));
        assert!(
            !scope.permits(resources::CODER_CHAT, Action::ReadSecret, Some(chat)),
            "a run credential must never read credential metadata"
        );
        assert!(
            !scope.permits(resources::CODER_CHAT, Action::Create, Some(chat)),
            "a run credential must never create"
        );
        assert!(scope.permits(resources::CODER_CHAT, Action::Run, None));

        // Resource-allow-listed credential: creation with a brand-new id
        // fails closed (the id-less type-set question is only answered by
        // allow-list-free scopes), and rows outside the list never answer.
        let pinned = record_with(vec![
            SCOPE_CODER_AGENTS_CREATE.to_owned(),
            resource_scope_entry(chat),
        ]);
        let scope = pinned.authorization_scope().expect("restricted");
        assert!(!scope.permits(resources::CODER_CHAT, Action::Create, None));
        assert!(!scope.permits(resources::CODER_CHAT, Action::Create, Some(Uuid::new_v4())));
        assert!(scope.permits(resources::CODER_CHAT, Action::Create, Some(chat)));
        assert!(!scope.permits(resources::CODER_CHAT, Action::Run, Some(chat)));
    }

    #[test]
    fn audit_alias_keeps_legacy_tokens_intersecting_and_stays_unadvertised() {
        // The canonical name the audit handlers require maps identically to
        // the legacy catalog name.
        assert_eq!(
            scope_pair(SCOPE_LEGACY_AUDIT_READ),
            scope_pair(SCOPE_AUDIT_LOG_READ)
        );
        assert_eq!(
            canonical_scope(SCOPE_LEGACY_AUDIT_READ),
            SCOPE_AUDIT_LOG_READ
        );
        assert!(
            !MINTABLE_SCOPES.contains(&SCOPE_LEGACY_AUDIT_READ),
            "aliases must not be advertised as mintable catalog names"
        );
        for (alias, canonical) in SCOPE_ALIASES {
            assert_eq!(canonical_scope(alias), *canonical);
            assert!(MINTABLE_SCOPES.contains(canonical));
            assert!(
                scope_pair(alias).is_some(),
                "alias `{alias}` must keep mapping for already-stored tokens"
            );
        }
        // A restricted token stored before the rename keeps its exact
        // (audit_log, read) intersection.
        use crate::authorization::model::{Action, resources};
        let allowed = Uuid::new_v4();
        let legacy = record_with(vec![
            SCOPE_LEGACY_AUDIT_READ.to_owned(),
            resource_scope_entry(allowed),
        ]);
        let scope = legacy.authorization_scope().expect("restricted");
        assert!(scope.permits(resources::AUDIT_LOG, Action::Read, Some(allowed)));
        assert!(!scope.permits(resources::AUDIT_LOG, Action::Update, Some(allowed)));
    }

    #[test]
    fn generic_update_and_file_create_have_engine_mappings() {
        assert_eq!(
            scope_pair(SCOPE_UPDATE),
            Some(("*".to_owned(), "update".to_owned()))
        );
        assert_eq!(
            scope_pair(SCOPE_FILE_CREATE),
            Some(("file".to_owned(), "create".to_owned()))
        );
    }

    #[test]
    fn deployment_scopes_map_to_the_id_less_deployment_pseudo_resource() {
        // The scheduling lane's handoff (reports/scheduling-authorization-
        // lane.md): `deployment:read`/`deployment:update` stand for the
        // site-scoped `deployment` pseudo-resource the quiet-hours surface
        // evaluates with `id == None`.
        assert_eq!(
            scope_pair(SCOPE_DEPLOYMENT_READ),
            Some(("deployment".to_owned(), "read".to_owned()))
        );
        assert_eq!(
            scope_pair(SCOPE_DEPLOYMENT_UPDATE),
            Some(("deployment".to_owned(), "update".to_owned()))
        );
        // A restricted credential carrying the deployment write scope
        // passes only its verb's type-set question when it is not pinned
        // to concrete ids: an allow-list cannot prove the global, ID-less
        // pseudo-resource is inside it, so the address question fails
        // closed (and the scheduling lane's own `any_resource` gate stays
        // in front end to end).
        use crate::authorization::model::Action;
        let restricted = record_with(vec![
            SCOPE_DEPLOYMENT_UPDATE.to_owned(),
            resource_scope_entry(Uuid::new_v4()),
        ]);
        let scope = restricted.authorization_scope().expect("restricted");
        assert!(!scope.permits("deployment", Action::Update, None));
        assert!(!scope.permits("deployment", Action::Read, None));
        assert!(!scope.permits("workspace", Action::Update, None));
        // Unpinned, the same verb covers the id-less site pseudo-resource.
        let site = record_with(vec![SCOPE_DEPLOYMENT_UPDATE.to_owned()]);
        let scope = site.authorization_scope().expect("restricted");
        assert!(scope.permits("deployment", Action::Update, None));
        assert!(!scope.permits("deployment", Action::Read, None));
        assert!(!scope.permits("workspace", Action::Update, None));
        // Backward compatibility: adding these names changes nothing for
        // existing credentials — the generic `read` name still covers the
        // deployment read pair exactly as before.
        let reader = record_with(vec![SCOPE_READ.to_owned()]);
        assert!(
            reader
                .authorization_scope()
                .is_none_or(|scope| scope.permits("deployment", Action::Read, None)),
            "unrestricted readers keep today's behavior"
        );
    }

    #[test]
    fn idpsync_scopes_have_exact_pairs_and_fail_closed_ceilings() {
        use crate::authorization::model::{Action, resources};

        assert!(MINTABLE_SCOPES.contains(&SCOPE_IDPSYNC_SETTINGS_READ));
        assert!(MINTABLE_SCOPES.contains(&SCOPE_IDPSYNC_SETTINGS_UPDATE));
        assert_eq!(
            scope_pair(SCOPE_IDPSYNC_SETTINGS_READ),
            Some((resources::IDPSYNC_SETTINGS.to_owned(), "read".to_owned()))
        );
        assert_eq!(
            scope_pair(SCOPE_IDPSYNC_SETTINGS_UPDATE),
            Some((resources::IDPSYNC_SETTINGS.to_owned(), "update".to_owned()))
        );

        let organization = Uuid::new_v4();
        let reader = record_with(vec![SCOPE_IDPSYNC_SETTINGS_READ.to_owned()]);
        let scope = reader.authorization_scope().expect("restricted");
        assert!(scope.permits(resources::IDPSYNC_SETTINGS, Action::Read, None));
        assert!(
            scope.permits(
                resources::IDPSYNC_SETTINGS,
                Action::Read,
                Some(organization),
            )
        );
        assert!(!scope.permits(resources::IDPSYNC_SETTINGS, Action::Update, None));
        assert!(
            !scope.permits(
                resources::ASSIGN_ORG_ROLE,
                Action::Update,
                Some(organization),
            ),
            "settings read never delegates role assignment"
        );

        let writer = record_with(vec![SCOPE_IDPSYNC_SETTINGS_UPDATE.to_owned()]);
        let scope = writer.authorization_scope().expect("restricted");
        assert!(scope.permits(resources::IDPSYNC_SETTINGS, Action::Update, None));
        assert!(!scope.permits(resources::IDPSYNC_SETTINGS, Action::Read, None));
        assert!(
            !scope.permits(
                resources::ASSIGN_ORG_ROLE,
                Action::Update,
                Some(organization),
            ),
            "the settings write scope is not an assign_org_role.update grant"
        );

        // The existing generic update verb supplies the separate PAT
        // intersection needed by the planned per-row delegation check. The
        // later handler must still require idpsync_settings:update explicitly
        // and must still evaluate assign_org_role.update for every change.
        let delegated = record_with(vec![
            SCOPE_IDPSYNC_SETTINGS_UPDATE.to_owned(),
            SCOPE_UPDATE.to_owned(),
        ]);
        let scope = delegated.authorization_scope().expect("restricted");
        assert!(scope.permits(resources::IDPSYNC_SETTINGS, Action::Update, None));
        assert!(
            scope.permits(
                resources::ASSIGN_ORG_ROLE,
                Action::Update,
                Some(organization),
            )
        );
        assert!(!scope.permits(resources::IDPSYNC_SETTINGS, Action::Read, None));
        assert!(!scope.permits(resources::ASSIGN_ORG_ROLE, Action::Read, None));
    }

    #[test]
    fn idpsync_scope_allow_lists_pin_orgs_and_existing_pairs_stay_unchanged() {
        use crate::authorization::model::{Action, resources};

        let organization = Uuid::new_v4();
        let other_organization = Uuid::new_v4();
        let pinned = record_with(vec![
            SCOPE_IDPSYNC_SETTINGS_UPDATE.to_owned(),
            SCOPE_UPDATE.to_owned(),
            resource_scope_entry(organization),
        ]);
        let scope = pinned.authorization_scope().expect("restricted");
        assert!(
            scope.permits(
                resources::IDPSYNC_SETTINGS,
                Action::Update,
                Some(organization),
            )
        );
        assert!(
            scope.permits(
                resources::ASSIGN_ORG_ROLE,
                Action::Update,
                Some(organization),
            )
        );
        assert!(
            !scope.permits(
                resources::IDPSYNC_SETTINGS,
                Action::Update,
                Some(other_organization),
            )
        );
        assert!(
            !scope.permits(
                resources::ASSIGN_ORG_ROLE,
                Action::Update,
                Some(other_organization),
            )
        );
        assert!(
            !scope.permits(resources::IDPSYNC_SETTINGS, Action::Update, None),
            "an org-pinned PAT cannot answer the deployment type-set check"
        );

        // Existing wildcard and resource-specific mappings are untouched.
        // Later IdP-sync handlers must still enforce their exact
        // `require_scope` literal before this engine intersection; generic
        // read/update PATs do not become route-authorized by these pairs.
        assert_eq!(
            scope_pair(SCOPE_READ),
            Some(("*".to_owned(), "read".to_owned()))
        );
        assert_eq!(
            scope_pair(SCOPE_UPDATE),
            Some(("*".to_owned(), "update".to_owned()))
        );
        assert_eq!(
            scope_pair(SCOPE_AUDIT_LOG_READ),
            Some((resources::AUDIT_LOG.to_owned(), "read".to_owned()))
        );
        assert_eq!(
            scope_pair(SCOPE_WORKSPACE_UPDATE),
            Some((resources::WORKSPACE.to_owned(), "update".to_owned()))
        );
    }
}
