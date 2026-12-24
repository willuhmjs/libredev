//! Secrets domain types: metadata projections, value wrappers, delivery
//! candidates, access, and budgets.
//!
//! Redaction contract (spec 18 section 1.16): [`SecretText`] is the only type
//! that carries plaintext. Its `Debug` output is always redacted, it has no
//! `Display`, and equality comparison is intentionally not implemented so
//! plaintext never doubles as a comparison oracle. Metadata structs carry no
//! value or ciphertext field at all: the metadata read path is a SQL column
//! projection, not app-layer filtering (spec 18 item 12).

use std::{collections::BTreeSet, fmt};

use chrono::{DateTime, Utc};
use uuid::Uuid;

/// A secret plaintext held briefly in memory.
///
/// The inner bytes are reachable only through [`SecretText::expose`], which
/// every call site must treat as never-loggable.
#[derive(Clone)]
pub struct SecretText(String);

impl SecretText {
    /// Wrap a plaintext value.
    #[must_use]
    pub fn new(plaintext: impl Into<String>) -> Self {
        Self(plaintext.into())
    }

    /// Borrow the plaintext. The result must never be logged, formatted into
    /// an error, or returned from a metadata endpoint (spec 18 section 1.16).
    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }

    /// Stored byte length of the plaintext.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether the plaintext is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for SecretText {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The length is metadata-safe and useful when debugging budgets.
        formatter
            .debug_struct("SecretText")
            .field("value", &"[redacted]")
            .field("len", &self.0.len())
            .finish()
    }
}

/// Vault (user-managed) secret visibility scope, mirroring the
/// `vault_secrets.scope` CHECK constraint in migration 0002.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VaultScope {
    /// Personal secret; `owner_id` must be the acting user.
    Owner,
    /// Shared with one workspace; `workspace_id` must be set.
    Workspace,
    /// Shared with every member of the organization.
    Organization,
}

impl VaultScope {
    /// The `vault_secrets.scope` column text.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Owner => "owner",
            Self::Workspace => "workspace",
            Self::Organization => "organization",
        }
    }

    /// Parse the column text.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "owner" => Some(Self::Owner),
            "workspace" => Some(Self::Workspace),
            "organization" => Some(Self::Organization),
            _ => None,
        }
    }
}

/// Vault secret metadata. There is deliberately no value or ciphertext
/// field: metadata reads use the [`crate::secrets::store::VAULT_METADATA_PROJECTION`]
/// SQL projection (spec 18 item 12).
#[derive(Clone, Debug)]
pub struct VaultSecret {
    pub id: Uuid,
    pub organization_id: Uuid,
    pub owner_id: Option<Uuid>,
    pub workspace_id: Option<Uuid>,
    pub name: String,
    pub description: String,
    pub scope: VaultScope,
    pub env_name: String,
    pub file_path: String,
    pub enabled: bool,
    pub expires_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Vault metadata plus the decrypted value. Reachable only from the
/// build-time injection path ([`crate::secrets::SecretsService::vault_secret_values_for_build`])
/// and delivery materialization, never from a REST metadata handler
/// (spec 18 section 1.6).
#[derive(Clone)]
pub struct VaultSecretValue {
    pub metadata: VaultSecret,
    pub value: SecretText,
}

impl fmt::Debug for VaultSecretValue {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("VaultSecretValue")
            .field("name", &self.metadata.name)
            .field("value", &"[redacted]")
            .finish()
    }
}

/// Input for creating a vault secret.
#[derive(Clone, Debug)]
pub struct CreateVaultSecret {
    pub organization_id: Uuid,
    pub name: String,
    pub description: String,
    pub scope: VaultScope,
    /// Required for [`VaultScope::Owner`]; the acting user's id.
    pub owner_id: Option<Uuid>,
    /// Required for [`VaultScope::Workspace`].
    pub workspace_id: Option<Uuid>,
    pub env_name: String,
    pub file_path: String,
    pub enabled: bool,
    pub value: SecretText,
    pub expires_at: Option<DateTime<Utc>>,
}

/// Input for updating a vault secret. `None` leaves a field unchanged;
/// `Some(None)` clears the expiry.
#[derive(Clone, Default)]
pub struct UpdateVaultSecret {
    pub value: Option<SecretText>,
    pub description: Option<String>,
    pub env_name: Option<String>,
    pub file_path: Option<String>,
    pub enabled: Option<bool>,
    pub expires_at: Option<Option<DateTime<Utc>>>,
    pub owner_id: Option<Uuid>,
    pub workspace_id: Option<Uuid>,
}

impl fmt::Debug for UpdateVaultSecret {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("UpdateVaultSecret")
            .field("value", &self.value.as_ref().map(|_| "[redacted]"))
            .field("description", &self.description)
            .field("env_name", &self.env_name)
            .field("file_path", &self.file_path)
            .field("enabled", &self.enabled)
            .field("expires_at", &self.expires_at)
            .field("owner_id", &self.owner_id)
            .field("workspace_id", &self.workspace_id)
            .finish()
    }
}

/// `workspace_secrets.source` enum values (migration 0004).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WorkspaceSecretSource {
    /// Provided to the build API by the template caller at build request.
    Request,
    /// Copied from a vault secret when the build started.
    CarryForward,
}

impl WorkspaceSecretSource {
    /// The `workspace_secrets.source` enum label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Request => "request",
            Self::CarryForward => "carry_forward",
        }
    }

    /// Parse the column text.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "request" => Some(Self::Request),
            "carry_forward" => Some(Self::CarryForward),
            _ => None,
        }
    }
}

/// Workspace build secret metadata. Deliberately carries no value column;
/// `cleared` reports the SQL-visible `value IS NULL` state so a cleared row
/// still renders in metadata lists (spec 01: value NULL once cleared).
#[derive(Clone, Debug)]
pub struct WorkspaceSecret {
    pub id: Uuid,
    pub workspace_id: Uuid,
    pub workspace_build_id: Uuid,
    pub name: String,
    pub env_name: String,
    pub file_path: String,
    pub ephemeral: bool,
    pub source: WorkspaceSecretSource,
    pub cleared: bool,
    pub created_at: DateTime<Utc>,
    pub cleared_at: Option<DateTime<Utc>>,
}

/// Workspace metadata plus the decrypted value. Reachable only from the
/// build-injection and agent-manifest delivery paths (spec 18 section 1.6).
#[derive(Clone)]
pub struct WorkspaceSecretValue {
    pub metadata: WorkspaceSecret,
    pub value: SecretText,
}

impl fmt::Debug for WorkspaceSecretValue {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("WorkspaceSecretValue")
            .field("name", &self.metadata.name)
            .field("value", &"[redacted]")
            .finish()
    }
}

/// Input for writing one workspace build secret. At least one of `env_name`
/// and `file_path` must be set, mirroring the `workspace_secrets_target`
/// CHECK constraint.
#[derive(Clone)]
pub struct PutWorkspaceSecret {
    pub name: String,
    pub value: SecretText,
    pub env_name: String,
    pub file_path: String,
    pub ephemeral: bool,
    pub source: WorkspaceSecretSource,
}

impl fmt::Debug for PutWorkspaceSecret {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PutWorkspaceSecret")
            .field("name", &self.name)
            .field("value", &"[redacted]")
            .field("env_name", &self.env_name)
            .field("file_path", &self.file_path)
            .field("ephemeral", &self.ephemeral)
            .field("source", &self.source)
            .finish()
    }
}

/// Organization-scoped caller authority, mirroring the `AuditAccess` pattern:
/// the middleware layer resolves the set of organizations the actor may act
/// in, and every query is filtered by it. A row outside the set reads as
/// not-found so existence never leaks across organizations.
#[derive(Clone, Debug)]
pub struct SecretAccess {
    pub actor_id: Uuid,
    pub organization_ids: BTreeSet<Uuid>,
    /// Restrict every vault read/write to rows owned by `actor_id`. Agent
    /// delivery uses the default organization view; self-service REST uses
    /// this owner-only view so organization membership never grants edit
    /// access to another member's secrets.
    pub(crate) owner_only: bool,
}

impl SecretAccess {
    /// Access for one actor limited to `organization_ids`.
    #[must_use]
    pub fn for_organizations(actor_id: Uuid, organization_ids: BTreeSet<Uuid>) -> Self {
        Self {
            actor_id,
            organization_ids,
            owner_only: false,
        }
    }

    /// Access for self-service user-secret lifecycle operations. Only rows
    /// owned by `actor_id` are visible, including to users who share an
    /// organization with the owner.
    #[must_use]
    pub fn for_owner(actor_id: Uuid, organization_ids: BTreeSet<Uuid>) -> Self {
        Self {
            actor_id,
            organization_ids,
            owner_only: true,
        }
    }

    /// Whether vault queries are restricted to the actor's own rows.
    #[must_use]
    pub(crate) const fn owner_only(&self) -> bool {
        self.owner_only
    }

    /// Whether the actor may act in `organization_id`.
    #[must_use]
    pub fn allows_organization(&self, organization_id: Uuid) -> bool {
        self.organization_ids.contains(&organization_id)
    }

    /// The organization set as a bindable vector.
    #[must_use]
    pub fn organization_list(&self) -> Vec<Uuid> {
        self.organization_ids.iter().copied().collect()
    }
}

/// Which side of the delivery policy a candidate belongs to. Build secrets
/// claim targets before user secrets, so they win shared targets
/// (spec 18 section 1.6).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CandidateOrigin {
    /// Workspace build secret with source `request`.
    Build,
    /// User-side secret: a `carry_forward` workspace row or a vault candidate.
    User,
}

/// One candidate for delivery into a workspace, already decrypted. This is
/// the input of the single centralized policy function
/// [`crate::secrets::policy::resolve_delivery`]; both the build-injection and
/// the agent-manifest paths call it, so they can never disagree
/// (spec 18 section 1.6).
#[derive(Clone)]
pub struct DeliveryCandidate {
    pub id: Uuid,
    pub origin: CandidateOrigin,
    pub name: String,
    pub env_name: String,
    pub file_path: String,
    /// False for disabled or expired user secrets. Build secrets cannot be
    /// disabled; the caller passes `true` for them. Cleared rows (`value`
    /// `None`) are never delivered regardless.
    pub enabled: bool,
    pub value: Option<SecretText>,
}

impl fmt::Debug for DeliveryCandidate {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DeliveryCandidate")
            .field("id", &self.id)
            .field("origin", &self.origin)
            .field("name", &self.name)
            .field("env_name", &self.env_name)
            .field("file_path", &self.file_path)
            .field("enabled", &self.enabled)
            .field("value", &"[redacted-or-none]")
            .finish()
    }
}

/// Deployment-wide file delivery switch (Coder `DisableUserSecretFilePath`).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum FilePathPolicy {
    /// File-path targets are delivered.
    #[default]
    Allowed,
    /// Every `file_path` target is dropped; env targets still deliver.
    Blocked,
}

/// Inputs to the delivery resolution policy.
#[derive(Clone, Copy, Debug, Default)]
pub struct DeliveryPolicy {
    pub file_path: FilePathPolicy,
}

/// A candidate with its delivery outcome. Empty/`None` delivered targets mean
/// the secret is not delivered on that target because it is disabled, unset,
/// cleared, policy-blocked, or claimed by another secret.
#[derive(Clone)]
pub struct DeliveredSecret {
    pub id: Uuid,
    pub origin: CandidateOrigin,
    pub name: String,
    pub delivered_env_name: Option<String>,
    pub delivered_file_path: Option<String>,
    /// Id of the secret that claimed this candidate's env target instead.
    pub env_replaced_by: Option<Uuid>,
    /// Id of the secret that claimed this candidate's file target instead.
    pub file_replaced_by: Option<Uuid>,
    pub value: Option<SecretText>,
}

impl DeliveredSecret {
    /// Whether the secret is delivered on any target.
    #[must_use]
    pub fn delivered(&self) -> bool {
        self.delivered_env_name.is_some() || self.delivered_file_path.is_some()
    }
}

impl fmt::Debug for DeliveredSecret {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DeliveredSecret")
            .field("id", &self.id)
            .field("origin", &self.origin)
            .field("name", &self.name)
            .field("delivered_env_name", &self.delivered_env_name)
            .field("delivered_file_path", &self.delivered_file_path)
            .field("env_replaced_by", &self.env_replaced_by)
            .field("file_replaced_by", &self.file_replaced_by)
            .field("value", &"[redacted-or-none]")
            .finish()
    }
}

/// Byte and count budgets. Defaults mirror the Coder user-secrets limits
/// (50 secrets, 200 KiB stored total, 24 KiB env budget, 24 KiB per value).
/// "Stored" counts ciphertext bytes after envelope encryption, per
/// spec 18 section 1.6; the per-value limit applies to the plaintext.
#[derive(Clone, Copy, Debug)]
pub struct SecretsBudgets {
    /// Max live vault secrets per organization+owner bucket.
    pub vault_per_owner: i64,
    /// Max stored (encrypted) vault value bytes per organization+owner bucket.
    pub vault_total_stored_bytes: i64,
    /// Max stored (encrypted) bytes across env-targeted vault rows per owner bucket.
    pub vault_env_stored_bytes: i64,
    /// Max plaintext bytes for any single secret value.
    pub secret_value_bytes: i64,
    /// Max stored (encrypted) bytes across env-targeted rows per build.
    pub build_env_stored_bytes: i64,
    /// Max stored (encrypted) bytes across all rows per build.
    pub build_total_stored_bytes: i64,
}

impl Default for SecretsBudgets {
    fn default() -> Self {
        Self {
            vault_per_owner: 50,
            vault_total_stored_bytes: 200 * 1024,
            vault_env_stored_bytes: 24 * 1024,
            secret_value_bytes: 24 * 1024,
            build_env_stored_bytes: 24 * 1024,
            build_total_stored_bytes: 200 * 1024,
        }
    }
}
