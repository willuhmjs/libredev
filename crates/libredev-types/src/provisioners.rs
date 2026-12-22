//! Provisioner daemon and key payloads.

use crate::jobs::JobRef;
use crate::wire_enum;
use serde::{Deserialize, Serialize};
use std::fmt;

wire_enum! {
    /// Provisioner kind. Open enum: `terraform` ships in v1, externally
    /// pluggable kinds arrive as `unknown` until SDKs update.
    ProvisionerType { Terraform }
}

wire_enum! {
    /// Daemon availability.
    ProvisionerStatus { Offline, Idle, Busy }
}

/// Provisioner daemon (Coder `ProvisionerDaemon`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct Provisioner {
    pub id: uuid::Uuid,
    pub organization_id: uuid::Uuid,
    pub name: String,
    pub key_id: uuid::Uuid,
    pub version: String,
    pub api_version: String,
    pub kinds: Vec<ProvisionerType>,
    pub tags: std::collections::BTreeMap<String, String>,
    #[serde(default)]
    pub status: Option<ProvisionerStatus>,
    #[serde(default)]
    pub last_seen_at: Option<chrono::DateTime<chrono::Utc>>,
    #[serde(default)]
    pub current_job: Option<JobRef>,
    #[serde(default)]
    pub previous_job: Option<JobRef>,
    pub created_at: chrono::DateTime<chrono::Utc>,
}

/// Scoped provisioner key row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct ProvisionerKey {
    pub id: uuid::Uuid,
    pub organization_id: uuid::Uuid,
    pub name: String,
    pub tags: std::collections::BTreeMap<String, String>,
    pub created_at: chrono::DateTime<chrono::Utc>,
}

/// `POST /provisioners/keys` body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct CreateProvisionerKey {
    pub name: String,
    #[serde(default)]
    pub tags: std::collections::BTreeMap<String, String>,
}

/// Key row plus the one-time secret returned on create.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct CreatedProvisionerKey {
    pub key: ProvisionerKey,
    pub token: String,
}

impl fmt::Debug for CreatedProvisionerKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CreatedProvisionerKey")
            .field("key", &self.key)
            .field("token", &"<redacted>")
            .finish()
    }
}

/// Daemon token exchange result (`POST /provisioners/keys/{id}/token`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct ProvisionerToken {
    pub token: String,
}

impl fmt::Debug for ProvisionerToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProvisionerToken")
            .field("token", &"<redacted>")
            .finish()
    }
}
