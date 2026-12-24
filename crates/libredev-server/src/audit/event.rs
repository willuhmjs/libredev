//! Audit event and request-context model.

use std::{collections::BTreeMap, fmt, net::SocketAddr, str::FromStr};

use axum::http::{header::USER_AGENT, request::Parts};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use uuid::Uuid;

use crate::{authn::AuthContext, middleware::ClientIp};

use super::{
    context::{AuditAccess, AuditOrganization},
    diff::{Audit, AuditDiffError, AuditDiffField},
};

/// Audited verb. Deprecated connection verbs are deliberately excluded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditAction {
    Create,
    Write,
    Delete,
    Start,
    Stop,
    Login,
    Logout,
    Register,
    RequestPasswordReset,
    /// Fallback for values introduced by a newer server.
    #[serde(other)]
    Unknown,
}

impl AuditAction {
    /// Supported actions in wire order.
    pub const ALL: [Self; 9] = [
        Self::Create,
        Self::Write,
        Self::Delete,
        Self::Start,
        Self::Stop,
        Self::Login,
        Self::Logout,
        Self::Register,
        Self::RequestPasswordReset,
    ];

    /// Stable wire representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Create => "create",
            Self::Write => "write",
            Self::Delete => "delete",
            Self::Start => "start",
            Self::Stop => "stop",
            Self::Login => "login",
            Self::Logout => "logout",
            Self::Register => "register",
            Self::RequestPasswordReset => "request_password_reset",
            Self::Unknown => "unknown",
        }
    }

    fn infinitive(self) -> &'static str {
        match self {
            Self::Create => "create",
            Self::Write => "write",
            Self::Delete => "delete",
            Self::Start => "start",
            Self::Stop => "stop",
            Self::Login => "log in",
            Self::Logout => "log out",
            Self::Register => "register",
            Self::RequestPasswordReset => "request a password reset",
            Self::Unknown => "perform an unknown action on",
        }
    }

    fn past_tense(self) -> &'static str {
        match self {
            Self::Create => "created",
            Self::Write => "wrote",
            Self::Delete => "deleted",
            Self::Start => "started",
            Self::Stop => "stopped",
            Self::Login => "logged in to",
            Self::Logout => "logged out of",
            Self::Register => "registered",
            Self::RequestPasswordReset => "requested a password reset for",
            Self::Unknown => "performed an unknown action on",
        }
    }
}

impl fmt::Display for AuditAction {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Error returned when parsing a closed wire enum.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("not an audited {kind} name: {value}")]
pub struct UnknownWireName {
    /// Enum category.
    pub kind: &'static str,
    /// Rejected input.
    pub value: String,
}

impl FromStr for AuditAction {
    type Err = UnknownWireName;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|action| action.as_str() == value)
            .ok_or_else(|| UnknownWireName {
                kind: "action",
                value: value.to_owned(),
            })
    }
}

/// Auditable resource kind. Known values have variants and unknown values are
/// retained rather than rejected so newer producers remain readable.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum AuditResourceType {
    User,
    Organization,
    OrganizationMember,
    Group,
    Template,
    TemplateVersion,
    TemplateDryRun,
    Workspace,
    WorkspaceBuild,
    WorkspaceAgent,
    WorkspaceApp,
    ApiKey,
    CustomRole,
    Oauth2App,
    Oauth2AppSecret,
    ProvisionerKey,
    WorkspaceProxy,
    VaultSecret,
    GitSshKey,
    FavoriteWorkspace,
    /// Extension value outside the built-in catalog.
    Other(String),
}

impl AuditResourceType {
    /// Built-in values in wire order.
    pub const ALL: [Self; 20] = [
        Self::User,
        Self::Organization,
        Self::OrganizationMember,
        Self::Group,
        Self::Template,
        Self::TemplateVersion,
        Self::TemplateDryRun,
        Self::Workspace,
        Self::WorkspaceBuild,
        Self::WorkspaceAgent,
        Self::WorkspaceApp,
        Self::ApiKey,
        Self::CustomRole,
        Self::Oauth2App,
        Self::Oauth2AppSecret,
        Self::ProvisionerKey,
        Self::WorkspaceProxy,
        Self::VaultSecret,
        Self::GitSshKey,
        Self::FavoriteWorkspace,
    ];

    /// Stable wire representation.
    #[must_use]
    pub fn as_str(&self) -> &str {
        match self {
            Self::User => "user",
            Self::Organization => "organization",
            Self::OrganizationMember => "organization_member",
            Self::Group => "group",
            Self::Template => "template",
            Self::TemplateVersion => "template_version",
            Self::TemplateDryRun => "template_dry_run",
            Self::Workspace => "workspace",
            Self::WorkspaceBuild => "workspace_build",
            Self::WorkspaceAgent => "workspace_agent",
            Self::WorkspaceApp => "workspace_app",
            Self::ApiKey => "api_key",
            Self::CustomRole => "custom_role",
            Self::Oauth2App => "oauth2_app",
            Self::Oauth2AppSecret => "oauth2_app_secret",
            Self::ProvisionerKey => "provisioner_key",
            Self::WorkspaceProxy => "workspace_proxy",
            Self::VaultSecret => "vault_secret",
            Self::GitSshKey => "git_ssh_key",
            Self::FavoriteWorkspace => "favorite_workspace",
            Self::Other(value) => value,
        }
    }
}

impl fmt::Display for AuditResourceType {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl FromStr for AuditResourceType {
    type Err = std::convert::Infallible;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let known = Self::ALL
            .iter()
            .find(|resource| resource.as_str() == value)
            .cloned();
        Ok(known.unwrap_or_else(|| Self::Other(value.to_owned())))
    }
}

impl From<&str> for AuditResourceType {
    fn from(value: &str) -> Self {
        Self::from_str(value).unwrap_or_else(|never| match never {})
    }
}

impl From<String> for AuditResourceType {
    fn from(value: String) -> Self {
        Self::from(value.as_str())
    }
}

impl Serialize for AuditResourceType {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for AuditResourceType {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        Ok(Self::from(value))
    }
}

/// Outcome stored in the legacy status column. New reads and writes use the
/// HTTP status code and derive this value only for schema compatibility.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum AuditStatus {
    Success,
    Failed,
    #[default]
    Unknown,
}

impl AuditStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Success => "success",
            Self::Failed => "failed",
            Self::Unknown => "unknown",
        }
    }

    #[must_use]
    pub const fn from_status_code(status_code: i32) -> Self {
        if status_code == 0 {
            Self::Unknown
        } else if status_code >= 400 {
            Self::Failed
        } else {
            Self::Success
        }
    }

    #[must_use]
    pub const fn legacy_status_code(self) -> i32 {
        match self {
            Self::Success => 200,
            Self::Failed => 500,
            Self::Unknown => 0,
        }
    }
}

impl fmt::Display for AuditStatus {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl FromStr for AuditStatus {
    type Err = UnknownWireName;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "success" => Ok(Self::Success),
            "failed" => Ok(Self::Failed),
            "unknown" => Ok(Self::Unknown),
            _ => Err(UnknownWireName {
                kind: "status",
                value: value.to_owned(),
            }),
        }
    }
}

/// Compact actor projection embedded in an audit response. Email and status
/// remain available for search but are not added to the spec-16 wire object.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditUser {
    pub id: Uuid,
    pub username: String,
    pub name: String,
    pub avatar_url: String,
    #[serde(skip)]
    pub email: String,
    #[serde(skip)]
    pub status: String,
}

/// Compact organization projection embedded in an audit response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditOrganizationRef {
    pub id: Uuid,
    pub name: String,
    pub display_name: String,
}

/// Resource identity supplied to [`AuditEvent::new`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditResource {
    pub resource_type: AuditResourceType,
    pub resource_id: String,
    pub resource_target: String,
    pub resource_icon: String,
    pub resource_link: String,
    pub organization_id: Option<Uuid>,
    pub is_deleted: bool,
}

impl AuditResource {
    #[must_use]
    pub fn new(
        resource_type: impl Into<AuditResourceType>,
        resource_id: impl Into<String>,
    ) -> Self {
        Self {
            resource_type: resource_type.into(),
            resource_id: resource_id.into(),
            resource_target: String::new(),
            resource_icon: String::new(),
            resource_link: String::new(),
            organization_id: None,
            is_deleted: false,
        }
    }

    #[must_use]
    pub fn with_target(mut self, target: impl Into<String>) -> Self {
        self.resource_target = target.into();
        self
    }

    #[must_use]
    pub fn with_icon(mut self, icon: impl Into<String>) -> Self {
        self.resource_icon = icon.into();
        self
    }

    #[must_use]
    pub fn with_link(mut self, link: impl Into<String>) -> Self {
        self.resource_link = link.into();
        self
    }

    /// Flags the row as soft-deleted on the audit record (spec 12: the
    /// deletion of a resource renders differently in history).
    #[must_use]
    pub fn with_deleted(mut self, deleted: bool) -> Self {
        self.is_deleted = deleted;
        self
    }

    #[must_use]
    pub fn in_organization(mut self, organization_id: Uuid) -> Self {
        self.organization_id = Some(organization_id);
        self
    }

    #[must_use]
    pub fn deleted(mut self, is_deleted: bool) -> Self {
        self.is_deleted = is_deleted;
        if is_deleted {
            self.resource_link.clear();
        }
        self
    }
}

/// Linked workspace-secret metadata. Secret values have no representation in
/// this type.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkspaceSecretMetadata {
    pub id: Uuid,
    pub name: String,
}

/// Workspace-build context stored at the top level of `additional_fields`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BuildMetadata {
    pub workspace_name: String,
    pub build_number: i64,
    pub build_reason: String,
    pub workspace_owner: String,
    pub workspace_id: Uuid,
    #[serde(default)]
    pub workspace_secrets: Vec<WorkspaceSecretMetadata>,
}

/// Marker used when free-form context contains a value that must not be
/// persisted or returned.
pub const REDACTED: &str = "***REDACTED***";

const SECRET_KEY_MARKERS: [&str; 6] = [
    "password",
    "secret",
    "token",
    "credential",
    "privatekey",
    "apikey",
];

/// Whether a key conventionally contains secret material.
#[must_use]
pub fn is_secret_key(key: &str) -> bool {
    let normalized = normalize_key(key);
    SECRET_KEY_MARKERS
        .iter()
        .any(|marker| normalized.contains(marker))
}

fn normalize_key(key: &str) -> String {
    key.chars()
        .filter(|character| *character != '-' && *character != '_')
        .flat_map(char::to_lowercase)
        .collect()
}

/// Recursively redacts secret-looking values and environment values while
/// retaining non-sensitive metadata keys.
pub fn scrub_secret_values(value: &mut Value) {
    match value {
        Value::Object(map) => {
            for (key, child) in map.iter_mut() {
                let normalized = normalize_key(key);
                if is_secret_key(key) {
                    *child = Value::String(REDACTED.to_owned());
                } else if matches!(
                    normalized.as_str(),
                    "env" | "environment" | "environmentvariables"
                ) {
                    scrub_environment(child);
                } else {
                    scrub_secret_values(child);
                }
            }
        }
        Value::Array(items) => items.iter_mut().for_each(scrub_secret_values),
        _ => {}
    }
}

fn scrub_environment(value: &mut Value) {
    match value {
        Value::Array(entries) => {
            for entry in entries {
                if let Value::Object(fields) = entry {
                    for (key, child) in fields.iter_mut() {
                        if key.eq_ignore_ascii_case("value") || is_secret_key(key) {
                            *child = Value::String(REDACTED.to_owned());
                        } else {
                            scrub_secret_values(child);
                        }
                    }
                } else {
                    *entry = Value::String(REDACTED.to_owned());
                }
            }
        }
        Value::Object(entries) => {
            for child in entries.values_mut() {
                *child = Value::String(REDACTED.to_owned());
            }
        }
        _ => *value = Value::String(REDACTED.to_owned()),
    }
}

/// One audit row and its spec-16 response/export projection.
/// Internal join keys are skipped during serialization.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AuditEvent {
    pub id: Uuid,
    pub request_id: String,
    pub time: DateTime<Utc>,
    pub ip: String,
    pub user_agent: String,
    pub resource_type: AuditResourceType,
    pub resource_id: String,
    pub resource_target: String,
    pub resource_icon: String,
    pub action: AuditAction,
    pub diff: BTreeMap<String, AuditDiffField>,
    #[serde(default = "default_status_code")]
    pub status_code: i32,
    #[serde(default = "empty_object")]
    pub additional_fields: Value,
    pub description: String,
    pub resource_link: String,
    pub is_deleted: bool,
    #[serde(default)]
    pub organization: Option<AuditOrganizationRef>,
    #[serde(default)]
    pub user: Option<AuditUser>,
    #[serde(skip)]
    pub user_id: Option<Uuid>,
    #[serde(skip)]
    pub organization_id: Option<Uuid>,
    #[serde(skip)]
    pub is_agent: bool,
}

const fn default_status_code() -> i32 {
    200
}

fn empty_object() -> Value {
    Value::Object(Map::new())
}

impl AuditEvent {
    /// Build an event from request parts. The authentication middleware can
    /// provide [`AuthContext`] and [`AuditAccess`] extensions; [`ClientIp`],
    /// the request-id extension, and the user-agent header supply the remaining
    /// request context. Organization comes from the resource, an
    /// [`AuditOrganization`] extension, or a single-organization access scope.
    #[must_use]
    pub fn new(parts: &Parts, action: AuditAction, resource: AuditResource) -> Self {
        let auth = parts.extensions.get::<AuthContext>();
        let access = parts.extensions.get::<AuditAccess>();
        Self::build(parts, auth, access, action, resource)
    }

    /// Build an event with an explicitly extracted [`AuthContext`]. This is
    /// convenient in handlers whose authentication extractor does not insert
    /// the context back into request extensions.
    #[must_use]
    pub fn from_auth(
        parts: &Parts,
        auth: &AuthContext,
        action: AuditAction,
        resource: AuditResource,
    ) -> Self {
        let access = parts.extensions.get::<AuditAccess>();
        Self::build(parts, Some(auth), access, action, resource)
    }

    /// Build a background event without HTTP request metadata.
    #[must_use]
    pub fn background(action: AuditAction, resource: AuditResource) -> Self {
        Self::base(action, resource)
    }

    fn build(
        parts: &Parts,
        auth: Option<&AuthContext>,
        access: Option<&AuditAccess>,
        action: AuditAction,
        resource: AuditResource,
    ) -> Self {
        let mut event = Self::base(action, resource);
        event.user_id = auth
            .map(|context| context.user.id)
            .or_else(|| access.map(|context| context.actor_id));
        event.user = auth.map(|context| AuditUser {
            id: context.user.id,
            username: context.user.username.clone(),
            name: context.user.username.clone(),
            avatar_url: String::new(),
            email: context.user.email.clone(),
            status: format!("{:?}", context.user.status).to_lowercase(),
        });
        event.ip = parts
            .extensions
            .get::<ClientIp>()
            .map(|ClientIp(ip)| ip.to_string())
            .or_else(|| {
                parts
                    .extensions
                    .get::<axum::extract::ConnectInfo<SocketAddr>>()
                    .map(|axum::extract::ConnectInfo(address)| address.ip().to_string())
            })
            .unwrap_or_default();
        parts
            .headers
            .get(USER_AGENT)
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default()
            .clone_into(&mut event.user_agent);
        event.request_id = parts
            .extensions
            .get::<libredev_common::RequestId>()
            .map(ToString::to_string)
            .or_else(|| {
                parts
                    .headers
                    .get(libredev_common::REQUEST_ID_HEADER)
                    .and_then(|value| value.to_str().ok())
                    .map(str::to_owned)
            })
            .unwrap_or_default();
        if event.organization_id.is_none() {
            event.organization_id = parts
                .extensions
                .get::<AuditOrganization>()
                .map(|AuditOrganization(organization_id)| *organization_id)
                .or_else(|| {
                    access.and_then(|context| {
                        (context.organization_ids.len() == 1)
                            .then(|| context.organization_ids.iter().next().copied())
                            .flatten()
                    })
                });
        }
        event.recompute_description();
        event
    }

    fn base(action: AuditAction, resource: AuditResource) -> Self {
        let organization_id = resource.organization_id;
        let is_deleted = resource.is_deleted;
        let resource_link = if is_deleted {
            String::new()
        } else {
            resource.resource_link
        };
        let mut event = Self {
            id: Uuid::now_v7(),
            request_id: String::new(),
            time: Utc::now(),
            ip: String::new(),
            user_agent: String::new(),
            resource_type: resource.resource_type,
            resource_id: resource.resource_id,
            resource_target: resource.resource_target,
            resource_icon: resource.resource_icon,
            action,
            diff: BTreeMap::new(),
            status_code: default_status_code(),
            additional_fields: empty_object(),
            description: String::new(),
            resource_link,
            is_deleted,
            organization: None,
            user: None,
            user_id: None,
            organization_id,
            is_agent: false,
        };
        event.recompute_description();
        event
    }

    #[must_use]
    pub fn with_request_id(mut self, request_id: impl Into<String>) -> Self {
        self.request_id = request_id.into();
        self
    }

    #[must_use]
    pub fn with_ip(mut self, ip: impl Into<String>) -> Self {
        self.ip = ip.into();
        self
    }

    #[must_use]
    pub fn with_user_agent(mut self, user_agent: impl Into<String>) -> Self {
        self.user_agent = user_agent.into();
        self
    }

    #[must_use]
    pub fn with_target(mut self, target: impl Into<String>) -> Self {
        self.resource_target = target.into();
        self.recompute_description();
        self
    }

    #[must_use]
    pub fn with_link(mut self, link: impl Into<String>) -> Self {
        self.resource_link = if self.is_deleted {
            String::new()
        } else {
            link.into()
        };
        self
    }

    #[must_use]
    pub fn with_time(mut self, time: DateTime<Utc>) -> Self {
        self.time = time;
        self
    }

    /// Set the HTTP result. Values of 400 or greater render as failed
    /// attempts; zero represents an outcome not yet known.
    #[must_use]
    pub fn with_status_code(mut self, status_code: i32) -> Self {
        self.status_code = status_code;
        self.recompute_description();
        self
    }

    #[must_use]
    pub fn with_actor(mut self, user: AuditUser) -> Self {
        self.user_id = Some(user.id);
        self.user = Some(user);
        self.recompute_description();
        self
    }

    #[must_use]
    pub fn with_actor_id(mut self, user_id: Uuid) -> Self {
        self.user_id = Some(user_id);
        self.recompute_description();
        self
    }

    #[must_use]
    pub fn with_organization(mut self, organization_id: Uuid) -> Self {
        self.organization_id = Some(organization_id);
        self
    }

    #[must_use]
    pub fn with_organization_ref(mut self, organization: AuditOrganizationRef) -> Self {
        self.organization_id = Some(organization.id);
        self.organization = Some(organization);
        self
    }

    #[must_use]
    pub fn with_deleted(mut self, is_deleted: bool) -> Self {
        self.is_deleted = is_deleted;
        if is_deleted {
            self.resource_link.clear();
        }
        self
    }

    #[must_use]
    pub fn with_is_agent(mut self, is_agent: bool) -> Self {
        self.is_agent = is_agent;
        self
    }

    /// Compute a diff from two JSON snapshots using the resource field rules.
    #[must_use]
    pub fn with_diff(mut self, before: &Value, after: &Value) -> Self {
        self.diff = super::diff::diff(&self.resource_type, before, after);
        self
    }

    /// Compute create/update/delete diffs. `None` is the zero row, so creates
    /// only have new values and deletes only have old values.
    #[must_use]
    pub fn with_optional_diff(mut self, before: Option<&Value>, after: Option<&Value>) -> Self {
        self.diff = super::diff::diff_optional(&self.resource_type, before, after);
        self
    }

    /// Compute a diff using a type's [`Audit`] implementation.
    ///
    /// # Errors
    ///
    /// Returns an error when either value cannot be serialized to JSON.
    pub fn with_audit_diff<T: Audit>(
        mut self,
        before: Option<&T>,
        after: Option<&T>,
    ) -> Result<Self, AuditDiffError> {
        self.diff = T::diff(before, after)?;
        Ok(self)
    }

    #[must_use]
    pub fn with_diff_map(mut self, diff: BTreeMap<String, AuditDiffField>) -> Self {
        self.diff = diff;
        self
    }

    /// Merge free-form context after applying recursive redaction.
    #[must_use]
    pub fn with_additional(mut self, additional: Value) -> Self {
        let mut additional = additional;
        scrub_secret_values(&mut additional);
        self.additional_fields = additional;
        self
    }

    /// Merge workspace-build metadata into `additional_fields`.
    #[must_use]
    pub fn with_build_metadata(mut self, build: BuildMetadata) -> Self {
        let Ok(metadata) = serde_json::to_value(build) else {
            return self;
        };
        if !self.additional_fields.is_object() {
            self.additional_fields = empty_object();
        }
        if let (Value::Object(target), Value::Object(metadata)) =
            (&mut self.additional_fields, metadata)
        {
            target.extend(metadata);
        }
        self
    }

    /// Recompute the human description after actor, target, or status joins.
    pub fn recompute_description(&mut self) {
        let actor = self
            .user
            .as_ref()
            .map_or("unknown", |user| user.username.as_str());
        let resource = self.resource_type.as_str().replace('_', " ");
        let target = self.resource_target.trim();
        let suffix = if target.is_empty() {
            resource
        } else {
            format!("{resource} {target}")
        };
        self.description = if self.status_code >= 400 {
            format!(
                "{actor} unsuccessfully attempted to {} {suffix}",
                self.action.infinitive()
            )
        } else {
            format!("{actor} {} {suffix}", self.action.past_tense())
        };
        if self.is_deleted {
            self.resource_link.clear();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::authn::store::{AuthMethod, Role, TokenKind, TokenRecord, UserRecord, UserStatus};
    use axum::http::Request;
    use serde_json::json;

    fn auth_context() -> AuthContext {
        let user_id = Uuid::new_v4();
        AuthContext {
            user: UserRecord {
                id: user_id,
                email: "ada@example.com".to_owned(),
                username: "ada".to_owned(),
                hashed_password: String::new(),
                login_type: AuthMethod::Password,
                role: Role::Member,
                status: UserStatus::Active,
                created_at: Utc::now(),
                hashed_otp: None,
                otp_expires_at: None,
            },
            token: TokenRecord {
                id: "token".to_owned(),
                user_id,
                kind: TokenKind::Session,
                hashed_secret: String::new(),
                scopes: vec!["libredev:all".to_owned()],
                name: "session".to_owned(),
                created_at: Utc::now(),
                lifetime_secs: 3600,
                last_used_at: None,
                last_used_ip: None,
                expires_at: Utc::now() + chrono::Duration::hours(1),
                absolute_expires_at: None,
                auth_method: AuthMethod::Password,
                amr: crate::authn::store::Amr::PWD,
                revoked_at: None,
                csrf_token: None,
                pending_mfa: false,
            },
            transport: crate::authn::CredentialTransport::Bearer,
        }
    }

    #[test]
    fn action_catalog_excludes_deprecated_verbs() {
        let actions = AuditAction::ALL.map(AuditAction::as_str);
        assert_eq!(
            actions,
            [
                "create",
                "write",
                "delete",
                "start",
                "stop",
                "login",
                "logout",
                "register",
                "request_password_reset",
            ]
        );
        assert!("connect".parse::<AuditAction>().is_err());
        assert!("update".parse::<AuditAction>().is_err());
    }

    #[test]
    fn resource_types_keep_extension_values() {
        let custom = AuditResourceType::from("future_resource");
        assert_eq!(custom.as_str(), "future_resource");
        assert_eq!(
            serde_json::to_value(&custom).expect("serialize"),
            json!("future_resource")
        );
        assert_eq!(
            serde_json::from_value::<AuditResourceType>(json!("workspace_build"))
                .expect("deserialize"),
            AuditResourceType::WorkspaceBuild
        );
    }

    #[test]
    fn template_dry_run_is_a_first_class_resource_type() {
        // Promoted out of `Other`: the wire string is stable in both
        // directions, so rows written before the promotion still resolve.
        assert_eq!(
            AuditResourceType::from("template_dry_run"),
            AuditResourceType::TemplateDryRun
        );
        assert_ne!(
            AuditResourceType::from("template_dry_run"),
            AuditResourceType::Other("template_dry_run".to_owned())
        );
        assert_eq!(
            AuditResourceType::TemplateDryRun.as_str(),
            "template_dry_run"
        );
        assert_eq!(
            serde_json::to_value(&AuditResourceType::TemplateDryRun).expect("serialize"),
            json!("template_dry_run")
        );
        assert_eq!(
            serde_json::from_value::<AuditResourceType>(json!("template_dry_run"))
                .expect("deserialize"),
            AuditResourceType::TemplateDryRun
        );
        assert!(AuditResourceType::ALL.contains(&AuditResourceType::TemplateDryRun));
        let mut names = std::collections::BTreeSet::new();
        for resource in AuditResourceType::ALL {
            assert!(
                names.insert(resource.as_str().to_owned()),
                "duplicate wire name {:?}",
                resource.as_str()
            );
        }
    }

    #[test]
    fn request_builder_captures_auth_and_http_context() {
        let auth = auth_context();
        let actor = auth.user.id;
        let organization = Uuid::new_v4();
        let request_id = libredev_common::RequestId::generate();
        let mut request = Request::builder()
            .header(USER_AGENT, "audit-test/1.0")
            .body(())
            .expect("request");
        request.extensions_mut().insert(auth);
        request
            .extensions_mut()
            .insert(ClientIp("203.0.113.9".parse().expect("ip")));
        request.extensions_mut().insert(request_id.clone());
        let (parts, ()) = request.into_parts();
        let event = AuditEvent::new(
            &parts,
            AuditAction::Create,
            AuditResource::new(AuditResourceType::Workspace, Uuid::new_v4().to_string())
                .with_target("demo")
                .in_organization(organization),
        );
        assert_eq!(event.user_id, Some(actor));
        assert_eq!(event.organization_id, Some(organization));
        assert_eq!(event.ip, "203.0.113.9");
        assert_eq!(event.user_agent, "audit-test/1.0");
        assert_eq!(event.request_id, request_id.to_string());
        assert_eq!(event.user.as_ref().expect("user").email, "ada@example.com");
        let wire = serde_json::to_value(event).expect("wire");
        assert!(wire.get("user_id").is_none());
        assert!(wire["user"].get("email").is_none());
    }

    #[test]
    fn failed_attempt_has_status_and_description() {
        let event = AuditEvent::background(
            AuditAction::Delete,
            AuditResource::new(AuditResourceType::Template, "template-1").with_target("docs"),
        )
        .with_actor(AuditUser {
            id: Uuid::new_v4(),
            username: "ada".to_owned(),
            name: "Ada".to_owned(),
            avatar_url: String::new(),
            email: String::new(),
            status: "active".to_owned(),
        })
        .with_status_code(400);
        assert_eq!(event.status_code, 400);
        assert_eq!(
            event.description,
            "ada unsuccessfully attempted to delete template docs"
        );
        assert_eq!(AuditStatus::from_status_code(400), AuditStatus::Failed);
    }

    #[test]
    fn free_form_context_redacts_secrets_and_environment_values() {
        let event = AuditEvent::background(
            AuditAction::Write,
            AuditResource::new(AuditResourceType::Workspace, "workspace-1"),
        )
        .with_additional(json!({
            "token": "plain-text",
            "env": [{"name": "PUBLIC", "value": "sensitive"}],
            "nested": {"password": "secret"}
        }));
        assert_eq!(event.additional_fields["token"], json!(REDACTED));
        assert_eq!(event.additional_fields["env"][0]["name"], json!("PUBLIC"));
        assert_eq!(event.additional_fields["env"][0]["value"], json!(REDACTED));
        assert_eq!(
            event.additional_fields["nested"]["password"],
            json!(REDACTED)
        );
    }

    #[test]
    fn build_metadata_contains_secret_identity_without_secret_values() {
        let secret_id = Uuid::new_v4();
        let event = AuditEvent::background(
            AuditAction::Start,
            AuditResource::new(AuditResourceType::WorkspaceBuild, "build-1"),
        )
        .with_build_metadata(BuildMetadata {
            workspace_name: "demo".to_owned(),
            build_number: 7,
            build_reason: "initiator".to_owned(),
            workspace_owner: "ada".to_owned(),
            workspace_id: Uuid::new_v4(),
            workspace_secrets: vec![WorkspaceSecretMetadata {
                id: secret_id,
                name: "deploy-credential".to_owned(),
            }],
        });
        assert_eq!(
            event.additional_fields["workspace_secrets"][0]["id"],
            json!(secret_id)
        );
        assert_eq!(
            event.additional_fields["workspace_secrets"][0]["name"],
            json!("deploy-credential")
        );
        assert!(
            event.additional_fields["workspace_secrets"][0]
                .get("value")
                .is_none()
        );
    }
}
