//! Provisioner job payloads (spec 16 3.5).

use crate::wire_enum;
use serde::{Deserialize, Serialize};
use std::fmt;

wire_enum! {
    /// Canonical job status wire list (spec 26 P3): `pending`, never
    /// `queued`; `unknown` is the serde fallback the DB never emits.
    JobStatus { Pending, Running, Succeeded, Canceling, Canceled, Failed }
}

wire_enum! {
    /// Job kind on the wire.
    JobKind { WorkspaceBuild, TemplateVersionImport, TemplateVersionDryRun }
}

wire_enum! {
    /// Origin of a provisioner log line.
    LogSourceKind { ProvisionerDaemon, Provisioner }
}

wire_enum! {
    /// Log line severity.
    LogLevel { Trace, Debug, Info, Warn, Error }
}

/// Well-known job error codes; SCREAMING_SNAKE open string (Coder also emits
/// internal codes, so the field stays a plain string).
pub struct JobErrorCode;

impl JobErrorCode {
    pub const REQUIRED_TEMPLATE_VARIABLES: &str = "REQUIRED_TEMPLATE_VARIABLES";
    pub const INSUFFICIENT_QUOTA: &str = "INSUFFICIENT_QUOTA";
    pub const MISSING_TEMPLATE_PARAMETER: &str = "MISSING_TEMPLATE_PARAMETER";
}

/// Which resource a provisioner job operates on.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct JobInput {
    #[serde(default)]
    pub template_version_id: Option<uuid::Uuid>,
    #[serde(default)]
    pub workspace_build_id: Option<uuid::Uuid>,
    #[serde(default)]
    pub error: Option<String>,
}

/// Provisioner job (Coder `ProvisionerJob`; display-only metadata dropped).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct Job {
    pub id: uuid::Uuid,
    pub organization_id: uuid::Uuid,
    pub initiator_id: uuid::Uuid,
    pub kind: JobKind,
    pub status: JobStatus,
    #[serde(default)]
    pub error: Option<String>,
    #[serde(default)]
    pub error_code: Option<String>,
    pub created_at: chrono::DateTime<chrono::Utc>,
    #[serde(default)]
    pub started_at: Option<chrono::DateTime<chrono::Utc>>,
    #[serde(default)]
    pub completed_at: Option<chrono::DateTime<chrono::Utc>>,
    #[serde(default)]
    pub canceled_at: Option<chrono::DateTime<chrono::Utc>>,
    pub file_id: uuid::Uuid,
    pub tags: std::collections::BTreeMap<String, String>,
    pub queue_position: i32,
    pub queue_size: i32,
    pub input: JobInput,
    pub available_worker_ids: Vec<uuid::Uuid>,
    pub logs_overflowed: bool,
}

/// Job summary embedded in provisioner rows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct JobRef {
    pub id: uuid::Uuid,
    pub status: JobStatus,
}

/// One provisioner job log line. `stage` is a free string; the terraform
/// executor emits `start`, `plan`, `apply`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct JobLog {
    pub id: i64,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub source: LogSourceKind,
    pub level: LogLevel,
    pub stage: String,
    pub output: String,
}

/// Provisioner daemon match summary for a version or build.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct MatchedProvisioners {
    pub count: i32,
    pub available: i32,
    #[serde(default)]
    pub most_recently_seen: Option<chrono::DateTime<chrono::Utc>>,
}

/// Connection info for an externally run agent.
///
/// The mounted credentials route answers exactly one of two shapes, and this
/// type mirrors both: legacy token auth is `{command, agent_token}`;
/// instance-identity auth is `{command, identity_provider}` with no token at
/// all. `skip_serializing_if` keeps an absent `agent_token` off the wire
/// entirely — an identity answer never carries an `agent_token` key, not even
/// as `null` — so consumers branch on key presence, and `default` accepts the
/// other shape on decode.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct ExternalAgentCredentials {
    pub command: String,
    /// Bearer install token for token-authenticated agents. Absent for
    /// instance-identity agents; no token is minted on that path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_token: Option<String>,
    /// Exact cloud provider selector for instance-identity authentication
    /// (for example `aws-instance-identity`). Absent for token agents.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity_provider: Option<String>,
}

impl fmt::Debug for ExternalAgentCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExternalAgentCredentials")
            .field("command", &"<redacted>")
            .field(
                "agent_token",
                &self.agent_token.as_ref().map(|_| "<redacted>"),
            )
            .field("identity_provider", &self.identity_provider)
            .finish()
    }
}
