//! Audit log payloads.

use crate::common::UserRef;
use crate::organizations::OrganizationRef;
use crate::wire_enum;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

wire_enum! {
    /// Audited action (deprecated connect/disconnect/open/close dropped).
    AuditAction {
        Create, Write, Delete, Start, Stop, Login, Logout, Register,
        RequestPasswordReset,
    }
}

/// Well-known values for the open-string `AuditLog::resource_type`
/// (core subset, spec 16 section 3.6).
pub struct AuditResourceType;

impl AuditResourceType {
    pub const USER: &str = "user";
    pub const ORGANIZATION: &str = "organization";
    pub const ORGANIZATION_MEMBER: &str = "organization_member";
    pub const GROUP: &str = "group";
    pub const TEMPLATE: &str = "template";
    pub const TEMPLATE_VERSION: &str = "template_version";
    pub const WORKSPACE: &str = "workspace";
    pub const WORKSPACE_BUILD: &str = "workspace_build";
    pub const WORKSPACE_AGENT: &str = "workspace_agent";
    pub const WORKSPACE_APP: &str = "workspace_app";
    pub const API_KEY: &str = "api_key";
    pub const CUSTOM_ROLE: &str = "custom_role";
    pub const OAUTH2_APP: &str = "oauth2_app";
    pub const OAUTH2_APP_SECRET: &str = "oauth2_app_secret";
    pub const PROVISIONER_KEY: &str = "provisioner_key";
    pub const VAULT_SECRET: &str = "vault_secret";
    pub const GIT_SSH_KEY: &str = "git_ssh_key";
    pub const FAVORITE_WORKSPACE: &str = "favorite_workspace";
}

/// One changed field in an audit diff; `secret` masks the values.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct AuditDiffField {
    #[serde(default)]
    pub old: Option<Value>,
    #[serde(default)]
    pub new: Option<Value>,
    pub secret: bool,
}

/// Audit log entry.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct AuditLog {
    pub id: uuid::Uuid,
    pub request_id: String,
    pub time: chrono::DateTime<chrono::Utc>,
    pub ip: String,
    pub user_agent: String,
    pub resource_type: String,
    pub resource_id: String,
    pub resource_target: String,
    pub resource_icon: String,
    pub action: AuditAction,
    pub diff: BTreeMap<String, AuditDiffField>,
    pub status_code: i32,
    pub additional_fields: Value,
    pub description: String,
    pub resource_link: String,
    pub is_deleted: bool,
    #[serde(default)]
    pub organization: Option<OrganizationRef>,
    #[serde(default)]
    pub user: Option<UserRef>,
}
