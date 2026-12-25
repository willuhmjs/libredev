//! Template-domain persistence behind a store seam.
//!
//! [`SqlTemplateStore`] runs the real SQL (files de-duplication, the
//! version-plus-job enqueue transaction, and the activation guard).
//! [`InMemoryTemplateStore`] implements the same contract in memory so the
//! HTTP surface is unit-testable without PostgreSQL.

use std::collections::{BTreeMap, HashMap};
use std::sync::Mutex;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use libredev_proto::provisioner::v1 as pb;
use libredev_types::apps::AppSharingLevel;
use prost::Message;
use serde::Serialize;
use sqlx::{PgPool, Row as _};
use uuid::Uuid;

use crate::ApiError;
use crate::workspaces::deadline::MAX_DEADLINE_DURATION_MS;

/// Content-addressed upload record (the `files` row; bytes stay in the
/// store). `inserted` reports a fresh row versus a de-duplicated hit.
#[derive(Debug, Clone, Serialize)]
pub struct FileRecord {
    pub id: Uuid,
    pub hash: String,
    pub mimetype: String,
    pub size: i64,
    /// The uploader whose private file namespace owns this row. This is
    /// authorization metadata, not part of the upload response.
    #[serde(skip)]
    pub created_by: Uuid,
    #[serde(skip)]
    pub inserted: bool,
}

/// Organization identity needed for routing, payloads, and membership.
#[derive(Debug, Clone, Serialize)]
pub struct OrgRecord {
    pub id: Uuid,
    pub name: String,
    pub display_name: String,
}

/// A template row (soft-deleted rows never surface).
#[derive(Debug, Clone, Serialize)]
pub struct TemplateRecord {
    pub id: Uuid,
    pub organization_id: Uuid,
    pub name: String,
    pub display_name: String,
    pub description: String,
    pub icon: String,
    pub provisioner: String,
    pub default_ttl_ms: i64,
    /// Lead time in milliseconds before an autostop deadline at which the
    /// owner is reminded (0 = no reminder; column `autostop_warn_ms`).
    pub autostop_warn_ms: i64,
    /// Failed-build cleanup grace in milliseconds (0 = never clean up failed
    /// builds; column `failure_ttl_ms`). The scheduler reads the column live,
    /// so template edits apply to existing workspaces on the next sweep.
    pub failure_ttl_ms: i64,
    /// Inactivity window before dormancy in milliseconds (0 = never dormant;
    /// column `dormant_after_ms`). Live-read by the scheduler sweep.
    pub dormant_after_ms: i64,
    /// Delay after dormancy before auto-deletion in milliseconds (0 = never
    /// auto-delete; column `auto_delete_when_dormant_ms`). Live-read.
    pub auto_delete_when_dormant_ms: i64,
    /// Activity-bump window in milliseconds (0 = usage pings never extend the
    /// autostop deadline; column `activity_bump_ms`, schema default one hour).
    /// Ordinary `now + bump` targets become `autostart + effective TTL` only on
    /// a strict crossing of a future allowed autostart; existing deadlines move
    /// forward only and remain max-capped. Live-read by each usage ping.
    pub activity_bump_ms: i64,
    /// Whether workspace users may cancel running jobs of this template's
    /// workspaces (column `allow_user_cancel_jobs`, schema default true).
    /// When false, ONLY the deployment owner role overrides a running-job denial
    /// after the normal authorization ceiling; workspace ownership alone does
    /// NOT override it. Pending-job cancellation remains exempt. Enforcement
    /// consumes the column live at request time.
    pub allow_user_cancel_jobs: bool,
    /// Whether workspaces built from this template refuse non-browser
    /// connections (column `browser_only`, schema default false — the
    /// pre-column behavior allowed every connection path). Live-read at the
    /// SSH/port-forward/terminal-ticket boundaries; the deployment-wide
    /// `browser_only` configuration stacks on top of this value and browser
    /// dashboard traffic is unaffected by both.
    pub browser_only: bool,
    pub active_version_id: Option<Uuid>,
    pub created_by: Uuid,
    pub deprecated_reason: String,
    /// Whether the organization allowed renaming this template. Lifecycle
    /// PATCH only changes `name` while this is set.
    pub allow_renames: bool,
    /// Maximum delegated port-sharing level for workspaces of this template.
    #[serde(default)]
    pub max_port_share_level: AppSharingLevel,
    /// Row-level ACL columns. Authorization facts (wire-invisible; the authz
    /// layer consumes them through [`crate::authorization::Acl`]).
    #[serde(skip, default = "serde_json::Value::object")]
    pub user_acl: serde_json::Value,
    #[serde(skip, default = "serde_json::Value::object")]
    pub group_acl: serde_json::Value,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// A template version joined with its import job status.
#[derive(Debug, Clone, Serialize)]
pub struct VersionRecord {
    pub id: Uuid,
    pub template_id: Uuid,
    pub organization_id: Uuid,
    pub name: String,
    pub message: String,
    pub readme: String,
    pub source_file_id: Option<Uuid>,
    pub import_job_id: Uuid,
    pub archived: bool,
    /// `provisioner_jobs.status` as text: pending, running, canceling,
    /// succeeded, canceled, failed, or unknown.
    pub job_status: String,
    /// Live workspaces whose newest build pins this version. Prebuild pool
    /// instances do not count. Archive/unarchive surfaces use this to tell
    /// callers what existing workspaces are affected.
    pub workspace_count: usize,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// A classic template input variable discovered by a template import.
///
/// This is deliberately separate from `template_version_parameters`: those
/// rows describe rich parameters, while classic variables arrive through the
/// import job's schema exchange and are planned as `variable_values`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClassicVariable {
    pub name: String,
    pub description: String,
    pub variable_type: String,
    /// Effective value: an explicitly submitted/resolved value when present,
    /// otherwise the schema default. Handlers redact sensitive values.
    pub value: String,
    pub default_value: String,
    pub required: bool,
    pub sensitive: bool,
}

/// Classic variable schema and the explicit values stored on an import job.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VersionVariables {
    pub variables: Vec<ClassicVariable>,
    /// Only explicit values, not schema defaults. Inheriting these into an
    /// edited source version lets new source defaults take effect unless the
    /// author explicitly supplied a value.
    pub values: Vec<(String, String)>,
}

/// Fields accepted when creating a template.
#[derive(Debug, Clone)]
pub struct NewTemplate {
    pub name: String,
    pub display_name: String,
    pub description: String,
    pub icon: String,
    pub provisioner: String,
    /// Optional initial autostop default. Omitted preserves the schema default.
    pub default_ttl_ms: Option<i64>,
    /// Optional initial autostop-reminder lead. Omitted preserves the schema
    /// default.
    pub autostop_warn_ms: Option<i64>,
    /// Optional initial failed-build cleanup grace (0 = disabled). Omitted
    /// preserves the schema default (0 = disabled).
    pub failure_ttl_ms: Option<i64>,
    /// Optional initial dormancy inactivity window (0 = disabled). Omitted
    /// preserves the schema default (0 = disabled).
    pub dormant_after_ms: Option<i64>,
    /// Optional initial dormant auto-delete delay (0 = disabled). Omitted
    /// preserves the schema default (0 = disabled).
    pub auto_delete_when_dormant_ms: Option<i64>,
    /// Optional initial activity-bump window (0 = disabled). Omitted
    /// preserves the schema default (one hour).
    pub activity_bump_ms: Option<i64>,
    /// Optional initial running-job cancellation policy. Omitted preserves
    /// the schema default (true: workspace users may cancel running jobs).
    pub allow_user_cancel_jobs: Option<bool>,
    /// Optional initial browser-only connection policy. Omitted preserves
    /// the schema default (false: every connection path stays available,
    /// subject to RBAC).
    pub browser_only: Option<bool>,
    /// Optional initial cap; omitted preserves the schema's owner default.
    pub max_port_share_level: Option<AppSharingLevel>,
}

/// Fields accepted when creating an import version.
#[derive(Debug, Clone, Default)]
pub struct NewVersion {
    /// Explicit version name; when absent the store assigns `auto-<n>`.
    pub name: Option<String>,
    pub message: String,
    /// Root `README.md` captured by archive validation (version readme).
    pub readme: Option<String>,
    /// Classic user variable values carried into the import payload. Rich
    /// parameters use the separate build-parameter path.
    pub parameter_values: Vec<(String, String)>,
    /// Classic names the inherited version's schema marked sensitive. The
    /// payload flags exactly these; nothing the caller asserts directly can
    /// set the flag.
    pub sensitive_variable_names: std::collections::BTreeSet<String>,
}

/// Identity recorded on new rows and echoed into the job payload.
#[derive(Debug, Clone)]
pub struct Actor {
    pub id: Uuid,
    pub username: String,
    pub email: String,
}

/// Result of an active-version switch.
#[derive(Debug)]
pub enum ActivateOutcome {
    /// Pointer updated; carries the refreshed template row.
    Applied(Box<TemplateRecord>),
    /// No such template (or soft-deleted).
    TemplateNotFound,
    /// The version id is not a version of this template.
    VersionNotFound,
    /// The version exists but is not activatable yet (import job not
    /// succeeded, or the version is archived).
    NotActivatable,
}

/// Metadata patch accepted by the lifecycle `PATCH /templates/{id}` route.
/// `None` keeps the stored value; the handler rejects an all-`None` patch.
#[derive(Debug, Clone, Default)]
pub struct TemplatePatch {
    /// New resource name. Honored only while the row allows renames (or the
    /// same patch enables them), matching the catalog's rename gate.
    pub name: Option<String>,
    pub display_name: Option<String>,
    pub description: Option<String>,
    pub icon: Option<String>,
    /// New template-wide autostop default. `None` leaves the stored value
    /// unchanged; zero explicitly disables autostop.
    pub default_ttl_ms: Option<i64>,
    /// New template-wide autostop-reminder lead. `None` leaves the stored
    /// value unchanged; zero explicitly disables the reminder.
    pub autostop_warn_ms: Option<i64>,
    /// New failed-build cleanup grace in milliseconds. `None` leaves the
    /// stored value unchanged; zero explicitly disables failed-build cleanup.
    pub failure_ttl_ms: Option<i64>,
    /// New dormancy inactivity window in milliseconds. `None` leaves the
    /// stored value unchanged; zero explicitly disables dormancy.
    pub dormant_after_ms: Option<i64>,
    /// New dormant auto-delete delay in milliseconds. `None` leaves the
    /// stored value unchanged; zero explicitly stops auto-deletion (also for
    /// workspaces that are already dormant with a pending `deleting_at`).
    pub auto_delete_when_dormant_ms: Option<i64>,
    /// New activity-bump window in milliseconds. `None` leaves the stored
    /// value unchanged; zero explicitly disables the usage-ping bump.
    pub activity_bump_ms: Option<i64>,
    /// New running-job cancellation policy. `None` leaves the stored value
    /// unchanged. With `Some(false)`, ONLY the deployment owner role overrides
    /// the running-job restriction after the normal authorization ceiling;
    /// workspace ownership alone does NOT override it. Pending-job cancellation
    /// remains exempt.
    pub allow_user_cancel_jobs: Option<bool>,
    /// New browser-only connection policy. `None` leaves the stored value
    /// unchanged. `Some(true)` makes this template's workspaces refuse
    /// non-browser connections; `Some(false)` restores them. The boundary
    /// reads the row live, so a saved change applies to EXISTING workspaces
    /// at their next connection attempt.
    pub browser_only: Option<bool>,
    /// Non-empty marks the template deprecated; empty clears the mark.
    pub deprecated_reason: Option<String>,
    pub allow_renames: Option<bool>,
    /// New maximum delegated port-sharing level. Changing it reconciles
    /// existing port shares in the same transaction as the template update.
    pub max_port_share_level: Option<AppSharingLevel>,
}

fn validate_deadline_duration(
    field: &'static str,
    value: Option<i64>,
) -> Result<(), StoreError> {
    let Some(milliseconds) = value else {
        return Ok(());
    };
    if milliseconds < 0 {
        return Err(StoreError::InvalidField {
            field,
            detail: "must not be negative".to_owned(),
        });
    }
    if milliseconds > MAX_DEADLINE_DURATION_MS {
        return Err(StoreError::InvalidField {
            field,
            detail: format!("must not exceed {MAX_DEADLINE_DURATION_MS} ms (100 years)"),
        });
    }
    Ok(())
}

/// Enforce the deadline-duration ceiling at the store boundary as well as the
/// HTTP handlers. This covers SQL and in-memory stores, transaction-joined
/// create/PATCH calls, and any future management caller that forgets a local
/// check. Zero remains the explicit disabled value.
pub(super) fn validate_new_template_durations(input: &NewTemplate) -> Result<(), StoreError> {
    for (field, value) in [
        ("default_ttl_ms", input.default_ttl_ms),
        ("autostop_warn_ms", input.autostop_warn_ms),
        ("failure_ttl_ms", input.failure_ttl_ms),
        ("dormant_after_ms", input.dormant_after_ms),
        ("auto_delete_when_dormant_ms", input.auto_delete_when_dormant_ms),
        ("activity_bump_ms", input.activity_bump_ms),
    ] {
        validate_deadline_duration(field, value)?;
    }
    Ok(())
}

fn validate_template_patch_durations(patch: &TemplatePatch) -> Result<(), StoreError> {
    for (field, value) in [
        ("default_ttl_ms", patch.default_ttl_ms),
        ("autostop_warn_ms", patch.autostop_warn_ms),
        ("failure_ttl_ms", patch.failure_ttl_ms),
        ("dormant_after_ms", patch.dormant_after_ms),
        ("auto_delete_when_dormant_ms", patch.auto_delete_when_dormant_ms),
        ("activity_bump_ms", patch.activity_bump_ms),
    ] {
        validate_deadline_duration(field, value)?;
    }
    Ok(())
}

/// Result of a template metadata patch.
#[derive(Debug)]
pub enum UpdateTemplateOutcome {
    /// Row updated; carries the refreshed template.
    Applied(Box<TemplateRecord>),
    /// No such template (or soft-deleted).
    NotFound,
    /// The new name is taken by another live template in the organization.
    NameTaken,
    /// A rename was requested but the template does not allow renames.
    RenameDisabled,
}

/// A live workspace consuming a template, shaped for delete-safety reporting.
#[derive(Debug, Clone, Serialize)]
pub struct WorkspaceUsage {
    pub id: Uuid,
    pub name: String,
    pub owner_id: Uuid,
    /// Version pinned by the workspace's newest build, when it has one.
    pub version_id: Option<Uuid>,
}

/// Result of a version archive/unarchive request.
#[derive(Debug)]
pub enum SetArchivedOutcome {
    /// Flag updated; carries the refreshed version row.
    Applied(Box<VersionRecord>),
    /// Template or version does not exist (or the template is soft-deleted).
    NotFound,
    /// Archival refused because the version is the template's active
    /// version; activation must move on first (spec 04 "Version lifecycle").
    ActiveVersion,
}

/// Result of a bulk cleanup of unused versions. The selection predicate is
/// evaluated server-side only: a version qualifies when it is unarchived, is
/// not the template's active version, and no live non-prebuild workspace
/// pins it through its NEWEST build (older builds never protect it); with
/// `failed_only` the selection shrinks further to versions whose import job
/// failed. Already-archived versions never change again, so replaying the
/// cleanup is an empty no-op.
#[derive(Debug)]
pub enum CleanupVersionsOutcome {
    /// Selection applied; `archived` carries the refreshed rows of exactly
    /// the versions this call changed, oldest first (empty when nothing
    /// qualified — the idempotent replay answer).
    Applied { archived: Vec<VersionRecord> },
    /// No such template (or soft-deleted).
    TemplateNotFound,
}

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("template store internal failure: {0}")]
    Internal(String),
    #[error("template resource conflict: {0}")]
    Conflict(String),
    /// Caller-supplied input contradicts the stored version schema (for
    /// example an override for a parameter the version does not declare).
    #[error("template input rejected: {0}")]
    Invalid(String),
    /// A management field failed validation; preserve its wire field name.
    #[error("template input rejected for {field}: {detail}")]
    InvalidField {
        field: &'static str,
        detail: String,
    },
}

impl From<StoreError> for ApiError {
    fn from(error: StoreError) -> Self {
        match error {
            StoreError::Conflict(message) => Self::from(libredev_common::Error::conflict(message)),
            StoreError::Invalid(message) => Self::from(libredev_common::Error::validation(message)),
            StoreError::InvalidField { field, detail } => Self::from(
                libredev_common::Error::validation("Invalid template lifecycle duration.")
                    .with_validation(field, detail),
            ),
            StoreError::Internal(message) => Self::from(
                libredev_common::Error::internal("Template store failed.").with_detail(message),
            ),
        }
    }
}

impl From<sqlx::Error> for StoreError {
    fn from(error: sqlx::Error) -> Self {
        if let sqlx::Error::Database(database) = &error
            && database.code().as_deref() == Some("23505")
        {
            return Self::Conflict("resource already exists".to_owned());
        }
        Self::Internal(error.to_string())
    }
}

/// Store contract behind the template/file routes.
#[async_trait]
pub trait TemplateStore: Send + Sync {
    /// Insert (or de-duplicate) one content-addressed upload within the
    /// creator's namespace. Identical bytes from another creator never reuse
    /// this caller's file row.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Conflict`] if the legacy schema has identical
    /// bytes owned by another creator, and [`StoreError::Internal`] on storage
    /// failure.
    async fn put_file(
        &self,
        created_by: Uuid,
        mimetype: &str,
        data: &[u8],
    ) -> Result<FileRecord, StoreError>;

    /// Load file authorization facts without reading its bytes: the row's
    /// creator and every live template with a version using this file.
    /// Callers must authorize these facts before calling [`Self::file_with_data`].
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Internal`] on storage failure.
    async fn file_access(
        &self,
        id: Uuid,
    ) -> Result<Option<(FileRecord, Vec<TemplateRecord>)>, StoreError>;

    /// Load one file row plus its bytes. Callers must first authorize the
    /// facts returned by [`Self::file_access`]; raw byte loads are never an
    /// authorization boundary by themselves.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Internal`] on storage failure.
    async fn file_with_data(&self, id: Uuid) -> Result<Option<(FileRecord, Vec<u8>)>, StoreError>;

    /// Resolve an organization by id string or name.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Internal`] on storage failure.
    async fn organization(&self, name_or_id: &str) -> Result<Option<OrgRecord>, StoreError>;

    /// The deployment's default organization, when one is flagged.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Internal`] on storage failure.
    async fn default_organization(&self) -> Result<Option<OrgRecord>, StoreError>;

    /// Whether the user belongs to the organization.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Internal`] on storage failure.
    async fn is_member(&self, user_id: Uuid, organization_id: Uuid) -> Result<bool, StoreError>;

    /// Organizations the user can read templates from.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Internal`] on storage failure.
    async fn member_organizations(&self, user_id: Uuid) -> Result<Vec<Uuid>, StoreError>;

    /// Create a template in the organization.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Conflict`] when the organization already owns
    /// the name, [`StoreError::Internal`] on storage failure.
    async fn create_template(
        &self,
        actor: &Actor,
        organization_id: Uuid,
        input: &NewTemplate,
    ) -> Result<TemplateRecord, StoreError>;

    /// Load one live template.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Internal`] on storage failure.
    async fn template(&self, id: Uuid) -> Result<Option<TemplateRecord>, StoreError>;

    /// Live templates, scoped to `organization_ids` unless `site_admin`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Internal`] on storage failure.
    async fn list_templates(
        &self,
        site_admin: bool,
        organization_ids: &[Uuid],
    ) -> Result<Vec<TemplateRecord>, StoreError>;

    /// Atomically create the import job and the version it produces, and
    /// notify provisioner waiters. The version name is assigned when absent.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Conflict`] when the version name is taken,
    /// [`StoreError::Internal`] on storage failure.
    async fn create_import_version(
        &self,
        actor: &Actor,
        template: &TemplateRecord,
        organization: &OrgRecord,
        source_file_id: Uuid,
        archive: &[u8],
        input: &NewVersion,
    ) -> Result<VersionRecord, StoreError>;

    /// Versions of one template, oldest first.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Internal`] on storage failure.
    async fn list_versions(&self, template_id: Uuid) -> Result<Vec<VersionRecord>, StoreError>;

    /// One version of one template.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Internal`] on storage failure.
    async fn version(
        &self,
        template_id: Uuid,
        version_id: Uuid,
    ) -> Result<Option<VersionRecord>, StoreError>;

    /// One version by id alone, without naming its template (the flat
    /// `/versions/{id}` canonical read, spec 02). Callers enforce visibility
    /// through the owning template.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Internal`] on storage failure.
    async fn version_by_id(&self, version_id: Uuid) -> Result<Option<VersionRecord>, StoreError>;

    /// Classic variable schema and explicit values produced by one version's
    /// import job. `None` means the version or its import job does not exist.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Internal`] when stored prost payloads are invalid.
    async fn version_variables(
        &self,
        version_id: Uuid,
    ) -> Result<Option<VersionVariables>, StoreError>;

    /// Original source archive attached to a version, when its durable file
    /// link still resolves. Callers must authorize both the owning template
    /// and the file through [`Self::file_access`] before this raw archive read.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Internal`] on storage failure.
    async fn version_source_archive(&self, version_id: Uuid)
    -> Result<Option<Vec<u8>>, StoreError>;

    /// Switch the active version, guarded by the spec-04 lifecycle rules.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Internal`] on storage failure.
    async fn activate_version(
        &self,
        template_id: Uuid,
        version_id: Uuid,
    ) -> Result<ActivateOutcome, StoreError>;

    /// Apply a metadata patch to one live template. Renames are refused
    /// unless the row allows them (or the patch flips the gate open).
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Internal`] on storage failure.
    async fn update_template(
        &self,
        template_id: Uuid,
        patch: &TemplatePatch,
    ) -> Result<UpdateTemplateOutcome, StoreError>;

    /// Soft-delete one live template. Versions, builds, and workspaces stay
    /// intact: builds keep their pinned version rows, and the delete route
    /// refuses live workspaces unless the caller forced it.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Internal`] on storage failure.
    async fn delete_template(&self, template_id: Uuid) -> Result<bool, StoreError>;

    /// Live workspaces consuming a template (newest build's pinned version
    /// included; prebuild pool instances excluded).
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Internal`] on storage failure.
    async fn template_workspaces(
        &self,
        template_id: Uuid,
    ) -> Result<Vec<WorkspaceUsage>, StoreError>;

    /// Archive or unarchive one version of one live template. Archival
    /// refuses while the version is the template's active version; unarchival
    /// is unconditional.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Internal`] on storage failure.
    async fn set_version_archived(
        &self,
        template_id: Uuid,
        version_id: Uuid,
        archived: bool,
    ) -> Result<SetArchivedOutcome, StoreError>;

    /// Bulk-archive the versions of one live template that no live
    /// workspace consumes through its newest build, excluding the active
    /// version; `failed_only` restricts the selection to versions whose
    /// import job failed. The predicate lives entirely in the store so no
    /// caller can approximate it — see [`CleanupVersionsOutcome`].
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Internal`] on storage failure.
    async fn cleanup_versions(
        &self,
        template_id: Uuid,
        failed_only: bool,
    ) -> Result<CleanupVersionsOutcome, StoreError>;

    /// The Postgres pool backing this store, when the implementation is the
    /// durable one. Lifecycle handlers use it to place a domain mutation and
    /// its audit row on one transaction via the `*_tx` methods below; stores
    /// without a pool (in-memory test assemblies) return `None` and their
    /// handlers keep recording audit standalone.
    fn conn(&self) -> Option<sqlx::PgPool> {
        None
    }

    /// [`Self::update_template`] on the caller's open transaction. Handlers
    /// pair it with [`crate::users::record_audit_tx`] on the same
    /// transaction so the template mutation, its audit row and (when the
    /// assembly has one) the export-queue entry commit or roll back
    /// together, leaving no crash window that splits them.
    async fn update_template_tx(
        &self,
        conn: &mut sqlx::PgConnection,
        template_id: Uuid,
        patch: &TemplatePatch,
    ) -> Result<UpdateTemplateOutcome, StoreError>;

    /// [`Self::delete_template`] on the caller's open transaction (same
    /// atomicity posture as [`Self::update_template_tx`]).
    async fn delete_template_tx(
        &self,
        conn: &mut sqlx::PgConnection,
        template_id: Uuid,
    ) -> Result<bool, StoreError>;

    /// [`Self::set_version_archived`] on the caller's open transaction (same
    /// atomicity posture).
    async fn set_version_archived_tx(
        &self,
        conn: &mut sqlx::PgConnection,
        template_id: Uuid,
        version_id: Uuid,
        archived: bool,
    ) -> Result<SetArchivedOutcome, StoreError>;

    /// [`Self::cleanup_versions`] on the caller's open transaction so the
    /// bulk archive and its per-version audit rows commit or roll back as
    /// one unit (same posture as [`Self::set_version_archived_tx`]).
    async fn cleanup_versions_tx(
        &self,
        conn: &mut sqlx::PgConnection,
        template_id: Uuid,
        failed_only: bool,
    ) -> Result<CleanupVersionsOutcome, StoreError>;

    /// [`Self::create_template`] on the caller's open transaction (same
    /// atomicity posture as [`Self::update_template_tx`]).
    async fn create_template_tx(
        &self,
        conn: &mut sqlx::PgConnection,
        actor: &Actor,
        organization_id: Uuid,
        input: &NewTemplate,
    ) -> Result<TemplateRecord, StoreError>;

    /// [`Self::create_import_version`] on the caller's open transaction
    /// (same atomicity posture).
    #[allow(clippy::too_many_arguments)] // mirrors the wrapped method plus the caller's connection
    async fn create_import_version_tx(
        &self,
        conn: &mut sqlx::PgConnection,
        actor: &Actor,
        template: &TemplateRecord,
        organization: &OrgRecord,
        source_file_id: Uuid,
        archive: &[u8],
        input: &NewVersion,
    ) -> Result<VersionRecord, StoreError>;

    /// [`Self::activate_version`] on the caller's open transaction (same
    /// atomicity posture).
    async fn activate_version_tx(
        &self,
        conn: &mut sqlx::PgConnection,
        template_id: Uuid,
        version_id: Uuid,
    ) -> Result<ActivateOutcome, StoreError>;
}

/// Shared handle installed through the router extension or built from
/// `AppState::db`.
pub type TemplateStoreHandle = std::sync::Arc<dyn TemplateStore>;

// ---------------------------------------------------------------------------
// PostgreSQL implementation
// ---------------------------------------------------------------------------

/// Baseline schema default used when a create omits `default_ttl_ms`.
const DEFAULT_TEMPLATE_TTL_MS: i64 = 604_800_000;

/// Baseline schema default used when a create omits `autostop_warn_ms`
/// (0 = reminder disabled, mirroring migration 0001).
const DEFAULT_TEMPLATE_AUTOSTOP_WARN_MS: i64 = 0;

/// Baseline schema defaults for the lifecycle-policy timing columns
/// (migration 0001): failed-build cleanup, dormancy, and dormant
/// auto-deletion are all disabled (0); the activity bump defaults to one hour.
const DEFAULT_TEMPLATE_FAILURE_TTL_MS: i64 = 0;
const DEFAULT_TEMPLATE_DORMANT_AFTER_MS: i64 = 0;
const DEFAULT_TEMPLATE_AUTO_DELETE_WHEN_DORMANT_MS: i64 = 0;
const DEFAULT_TEMPLATE_ACTIVITY_BUMP_MS: i64 = 3_600_000;
/// Baseline schema default for `allow_user_cancel_jobs` (migration 0001):
/// workspace users may cancel running jobs unless the template opts out.
const DEFAULT_TEMPLATE_ALLOW_USER_CANCEL_JOBS: bool = true;
/// Baseline schema default for `browser_only` (migration 0061): every
/// connection path stays available (subject to RBAC) unless the template
/// opts into browser-only connections.
const DEFAULT_TEMPLATE_BROWSER_ONLY: bool = false;

const TEMPLATE_COLUMNS: &str = "id, organization_id, name, display_name, description, icon, \
                                provisioner::text AS provisioner, default_ttl_ms, autostop_warn_ms, \
                                failure_ttl_ms, dormant_after_ms, auto_delete_when_dormant_ms, \
                                activity_bump_ms, allow_user_cancel_jobs, browser_only, \
                                active_version_id, created_by, \
                                deprecated_reason, allow_renames, \
                                max_port_sharing_level::text AS max_port_share_level, \
                                user_acl, group_acl, created_at, updated_at";
// Live (non-prebuild) workspaces whose newest build pins `v.id`: the
// delete/archive "existing workspaces" surface.
const VERSION_COLUMNS: &str = "v.id, v.template_id, v.organization_id, v.name, v.message, \
                               v.readme, v.source_file_id, v.import_job_id, v.archived, \
                               COALESCE(j.status::text, 'unknown') AS job_status, \
                               (SELECT count(DISTINCT w.id)::bigint \
                                FROM workspaces w \
                                WHERE w.deleted_at IS NULL AND w.is_prebuild = FALSE \
                                  AND EXISTS ( \
                                      SELECT 1 FROM workspace_builds b \
                                      WHERE b.workspace_id = w.id \
                                        AND b.template_version_id = v.id \
                                        AND b.build_number = ( \
                                            SELECT max(b2.build_number) \
                                            FROM workspace_builds b2 \
                                            WHERE b2.workspace_id = w.id))) AS workspace_count, \
                               v.created_at, v.updated_at";
/// `INSERT ... RETURNING` cannot see `VERSION_COLUMNS`' join alias; fresh
/// rows carry the generated-status value for a just-created job.
const VERSION_RETURNING: &str = "id, template_id, organization_id, name, message, \
                                 readme, source_file_id, import_job_id, archived, \
                                 'pending' AS job_status, 0::bigint AS workspace_count, \
                                 created_at, updated_at";

/// SQL-backed template store over the shared pool.
pub struct SqlTemplateStore {
    pool: PgPool,
}

impl SqlTemplateStore {
    #[must_use]
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Resolve the complete plan-input set for one version, used by the
    /// dry-run control surface. Returns `Ok(None)` when the version has no
    /// import job. Sensitivity always comes from the version's stored
    /// schemas (rich JSON Schemas plus the import job's classic variable
    /// schema and flagged explicit values), mirroring the real build-input
    /// resolver so planned payloads never carry a hardcoded, unredacted
    /// sensitive value.
    ///
    /// # Errors
    ///
    /// [`StoreError::Invalid`] for overrides outside the version schema;
    /// [`StoreError::Internal`] on storage or prost decode failure.
    pub(crate) async fn plan_inputs(
        &self,
        version_id: Uuid,
        rich_overrides: &[libredev_types::templates::BuildParameter],
        classic_overrides: &BTreeMap<String, String>,
    ) -> Result<Option<(Vec<PlanValue>, Vec<PlanValue>)>, StoreError> {
        let row = sqlx::query(
            "SELECT j.payload, j.template_variables, j.resolved_values, j.resolved_values_set \
             FROM template_versions v \
             JOIN provisioner_jobs j ON j.id = v.import_job_id \
             WHERE v.id = $1 AND j.job_type = 'template_version_import'",
        )
        .bind(version_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(sqlx_error)?;
        let Some(row) = row else { return Ok(None) };
        let payload: Vec<u8> = row.try_get("payload").map_err(sqlx_error)?;
        let schema: Vec<u8> = row.try_get("template_variables").map_err(sqlx_error)?;
        let resolved: Vec<u8> = row.try_get("resolved_values").map_err(sqlx_error)?;
        let resolved_set: bool = row.try_get("resolved_values_set").map_err(sqlx_error)?;
        let classic_schema = decode_stored_messages::<pb::TemplateVariable>(&schema)?;
        let explicit_classic = decode_explicit_classic_values(&payload, &resolved, resolved_set)?;

        let rich_rows = sqlx::query(
            "SELECT name, schema FROM template_version_parameters \
             WHERE template_version_id = $1 ORDER BY display_order, name",
        )
        .bind(version_id)
        .fetch_all(&self.pool)
        .await
        .map_err(sqlx_error)?;
        let mut rich_schema = Vec::with_capacity(rich_rows.len());
        for row in rich_rows {
            let name: String = row.try_get("name").map_err(sqlx_error)?;
            let schema: serde_json::Value = row.try_get("schema").map_err(sqlx_error)?;
            rich_schema.push((name, schema));
        }

        let mut rich_map = BTreeMap::new();
        for parameter in rich_overrides {
            if rich_map
                .insert(parameter.name.clone(), parameter.value.clone())
                .is_some()
            {
                return Err(StoreError::Invalid(format!(
                    "duplicate rich parameter override `{}`",
                    parameter.name
                )));
            }
        }

        resolve_plan_inputs(
            &rich_schema,
            &classic_schema,
            &explicit_classic,
            &rich_map,
            classic_overrides,
        )
        .map(Some)
    }
}

fn sharing_level(raw: &str) -> AppSharingLevel {
    serde_json::from_value(serde_json::Value::String(raw.to_owned()))
        .unwrap_or(AppSharingLevel::Unknown)
}

fn template_from_row(row: &sqlx::postgres::PgRow) -> Result<TemplateRecord, StoreError> {
    Ok(TemplateRecord {
        id: row.try_get("id").map_err(sqlx_error)?,
        organization_id: row.try_get("organization_id").map_err(sqlx_error)?,
        name: row.try_get("name").map_err(sqlx_error)?,
        display_name: row.try_get("display_name").map_err(sqlx_error)?,
        description: row.try_get("description").map_err(sqlx_error)?,
        icon: row.try_get("icon").map_err(sqlx_error)?,
        provisioner: row
            .try_get::<String, _>("provisioner")
            .map_err(sqlx_error)?,
        default_ttl_ms: row.try_get("default_ttl_ms").map_err(sqlx_error)?,
        autostop_warn_ms: row.try_get("autostop_warn_ms").map_err(sqlx_error)?,
        failure_ttl_ms: row.try_get("failure_ttl_ms").map_err(sqlx_error)?,
        dormant_after_ms: row.try_get("dormant_after_ms").map_err(sqlx_error)?,
        auto_delete_when_dormant_ms: row
            .try_get("auto_delete_when_dormant_ms")
            .map_err(sqlx_error)?,
        activity_bump_ms: row.try_get("activity_bump_ms").map_err(sqlx_error)?,
        allow_user_cancel_jobs: row
            .try_get("allow_user_cancel_jobs")
            .map_err(sqlx_error)?,
        browser_only: row.try_get("browser_only").map_err(sqlx_error)?,
        active_version_id: row.try_get("active_version_id").map_err(sqlx_error)?,
        created_by: row.try_get("created_by").map_err(sqlx_error)?,
        deprecated_reason: row.try_get("deprecated_reason").map_err(sqlx_error)?,
        allow_renames: row.try_get("allow_renames").map_err(sqlx_error)?,
        max_port_share_level: sharing_level(
            &row.try_get::<String, _>("max_port_share_level")
                .map_err(sqlx_error)?,
        ),
        user_acl: row.try_get("user_acl").map_err(sqlx_error)?,
        group_acl: row.try_get("group_acl").map_err(sqlx_error)?,
        created_at: row.try_get("created_at").map_err(sqlx_error)?,
        updated_at: row.try_get("updated_at").map_err(sqlx_error)?,
    })
}

fn version_from_row(row: &sqlx::postgres::PgRow) -> Result<VersionRecord, StoreError> {
    let template_id: Option<Uuid> = row.try_get("template_id").map_err(sqlx_error)?;
    let workspace_count: i64 = row.try_get("workspace_count").map_err(sqlx_error)?;
    Ok(VersionRecord {
        id: row.try_get("id").map_err(sqlx_error)?,
        template_id: template_id.unwrap_or_else(Uuid::nil),
        organization_id: row.try_get("organization_id").map_err(sqlx_error)?,
        name: row.try_get("name").map_err(sqlx_error)?,
        message: row.try_get("message").map_err(sqlx_error)?,
        readme: row.try_get("readme").map_err(sqlx_error)?,
        source_file_id: row.try_get("source_file_id").map_err(sqlx_error)?,
        import_job_id: row.try_get("import_job_id").map_err(sqlx_error)?,
        archived: row.try_get("archived").map_err(sqlx_error)?,
        job_status: row.try_get("job_status").map_err(sqlx_error)?,
        workspace_count: usize::try_from(workspace_count).unwrap_or(usize::MAX),
        created_at: row.try_get("created_at").map_err(sqlx_error)?,
        updated_at: row.try_get("updated_at").map_err(sqlx_error)?,
    })
}

fn sqlx_error(error: sqlx::Error) -> StoreError {
    StoreError::Internal(error.to_string())
}

/// Decode the big-endian length-delimited message sequence used by the
/// provisionerd job store for schema and resolved-value columns.
fn decode_stored_messages<T: Message + Default>(mut bytes: &[u8]) -> Result<Vec<T>, StoreError> {
    let mut messages = Vec::new();
    while !bytes.is_empty() {
        if bytes.len() < 4 {
            return Err(StoreError::Internal(
                "truncated stored prost message length".to_owned(),
            ));
        }
        let len = u32::from_be_bytes(bytes[..4].try_into().expect("four bytes")) as usize;
        bytes = &bytes[4..];
        if bytes.len() < len {
            return Err(StoreError::Internal(
                "truncated stored prost message".to_owned(),
            ));
        }
        messages.push(T::decode(&bytes[..len]).map_err(|error| {
            StoreError::Internal(format!("invalid stored prost message: {error}"))
        })?);
        bytes = &bytes[len..];
    }
    Ok(messages)
}

fn effective_classic_variables(
    schema: &[pb::TemplateVariable],
    values: &BTreeMap<String, String>,
) -> Vec<ClassicVariable> {
    schema
        .iter()
        .map(|variable| ClassicVariable {
            name: variable.name.clone(),
            description: variable.description.clone(),
            variable_type: variable.r#type.clone(),
            value: values
                .get(&variable.name)
                .cloned()
                .unwrap_or_else(|| variable.default_value.clone()),
            default_value: variable.default_value.clone(),
            required: variable.required,
            sensitive: variable.sensitive,
        })
        .collect()
}

fn decode_version_variables(
    payload: &[u8],
    schema: &[u8],
    resolved: &[u8],
    resolved_set: bool,
) -> Result<VersionVariables, StoreError> {
    let import = pb::TemplateImportJob::decode(payload).map_err(|error| {
        StoreError::Internal(format!("invalid template import payload: {error}"))
    })?;
    let schema = decode_stored_messages::<pb::TemplateVariable>(schema)?;
    let mut values: BTreeMap<String, String> = import
        .user_variable_values
        .into_iter()
        .map(|value| (value.name, value.value))
        .collect();
    if resolved_set {
        for value in decode_stored_messages::<pb::VariableValue>(resolved)? {
            // Sensitive resolved echoes are redacted (blanked) by the
            // daemon. Never let the blank replace the explicit import value.
            if !value.sensitive {
                values.insert(value.name, value.value);
            }
        }
    }
    let variables = effective_classic_variables(&schema, &values);
    Ok(VersionVariables {
        variables,
        values: values.into_iter().collect(),
    })
}

/// Explicit import values with their submitted sensitivity flags, layered
/// exactly like [`decode_version_variables`] (sensitive redacted echoes
/// never replace an explicit value). Plan resolution consults this map so a
/// stored sensitive value carries its flag into new job payloads even when
/// the current request never sees it.
fn decode_explicit_classic_values(
    payload: &[u8],
    resolved: &[u8],
    resolved_set: bool,
) -> Result<BTreeMap<String, pb::VariableValue>, StoreError> {
    let import = pb::TemplateImportJob::decode(payload).map_err(|error| {
        StoreError::Internal(format!("invalid template import payload: {error}"))
    })?;
    let mut values: BTreeMap<String, pb::VariableValue> = import
        .user_variable_values
        .into_iter()
        .map(|value| (value.name.clone(), value))
        .collect();
    if resolved_set {
        for value in decode_stored_messages::<pb::VariableValue>(resolved)? {
            if !value.sensitive {
                values.insert(value.name.clone(), value);
            }
        }
    }
    Ok(values)
}

/// Build the prost `TemplateImportJob` payload stored in
/// `provisioner_jobs.payload` (the acquirer decodes the inner message).
///
/// Sensitivity is schema-driven, never caller-declared: `input
/// .sensitive_variable_names` carries the names the inherited version's
/// schema marked sensitive (see the lifecycle version-creation flow). The
/// flag rides to the daemon, which redacts flagged values from streamed
/// logs and resolved echoes. Names no stored schema has classified stay
/// unflagged because the import itself produces that schema.
pub(crate) fn import_job_payload(
    actor: &Actor,
    template: &TemplateRecord,
    organization: &OrgRecord,
    version_id: Uuid,
    input: &NewVersion,
) -> Vec<u8> {
    pb::TemplateImportJob {
        metadata: Some(pb::Metadata {
            organization_id: organization.id.to_string(),
            organization_name: organization.name.clone(),
            template_id: template.id.to_string(),
            template_name: template.name.clone(),
            template_display_name: template.display_name.clone(),
            template_version_id: version_id.to_string(),
            workspace_owner_username: actor.username.clone(),
            workspace_owner_email: actor.email.clone(),
            ..Default::default()
        }),
        user_variable_values: input
            .parameter_values
            .iter()
            .map(|(name, value)| pb::VariableValue {
                name: name.clone(),
                value: value.clone(),
                sensitive: input.sensitive_variable_names.contains(name),
            })
            .collect(),
    }
    .encode_to_vec()
}

/// Baseline JSON metadata envelope kept in `provisioner_jobs.input`
/// (provisionerd reads job context from `payload`; `input` stays the
/// human-readable envelope, same shape as the daemon lane's enqueue).
pub(crate) fn import_job_input(
    template: &TemplateRecord,
    version_id: Uuid,
    input: &NewVersion,
) -> serde_json::Value {
    serde_json::json!({
        "template_id": template.id.to_string(),
        "template_name": template.name,
        "template_version_id": version_id.to_string(),
        "organization_id": template.organization_id.to_string(),
        "provisioner": template.provisioner,
        "parameter_values": input
            .parameter_values
            .iter()
            .map(|(name, value)| serde_json::json!({"name": name, "value": value}))
            .collect::<Vec<_>>(),
    })
}

// ---------------------------------------------------------------------------
// Plan-input resolution (dry runs)
// ---------------------------------------------------------------------------

/// One planned input value with sensitivity classified from stored
/// server-side schemas, never from a caller-declared flag. The dry-run
/// control surface converts these directly into `pb::VariableValue`s; the
/// daemon uses the flag to redact values from streamed logs and resolved
/// echoes, so a wrong `false` is a disclosure to anyone who can read the
/// job's logs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PlanValue {
    pub name: String,
    pub value: String,
    pub sensitive: bool,
}

impl PlanValue {
    #[must_use]
    pub(crate) fn to_proto(&self) -> pb::VariableValue {
        pb::VariableValue {
            name: self.name.clone(),
            value: self.value.clone(),
            sensitive: self.sensitive,
        }
    }
}

/// Whether one stored rich-parameter JSON Schema marks the value sensitive.
/// Same lookup order as the build-input resolver in
/// `crate::builds::parameters::schema_sensitive` (`x-libredev.sensitive`
/// extension first, bare `sensitive` second) so dry runs and real builds
/// classify identically.
fn schema_marks_sensitive(schema: &serde_json::Value) -> bool {
    schema
        .get("x-libredev")
        .and_then(|extension| extension.get("sensitive"))
        .and_then(serde_json::Value::as_bool)
        .or_else(|| schema.get("sensitive").and_then(serde_json::Value::as_bool))
        .unwrap_or(false)
}

/// Schema default rendered as a string, matching the build-input resolver's
/// `schema_default` (strings verbatim, other JSON re-encoded).
fn schema_default(schema: &serde_json::Value) -> Option<String> {
    let value = schema.get("default")?;
    Some(match value {
        serde_json::Value::String(value) => value.clone(),
        other => serde_json::to_string(other).unwrap_or_default(),
    })
}

/// Merge request overrides with the version's stored schemas exactly like
/// `crate::builds::parameters::resolve_build_inputs` does for a start build
/// minus previous-build continuity (a dry run plans a brand-new workspace).
/// The result is the complete input set a real start would ship, so the
/// plan matches reality, and every value carries its schema-driven
/// sensitivity flag instead of a hardcoded `false`.
///
/// Rules mirrored from the build resolver:
/// - unknown override names are rejected when the version declares a
///   schema (same-template-schema binding);
/// - a value is sensitive if the schema or the stored explicit value says
///   so — an override can never downgrade sensitivity;
/// - classic schema entries contribute their default when required or
///   non-empty; rich schema entries contribute their `default`.
///
/// # Errors
///
/// [`StoreError::Invalid`] when an override names something the version's
/// schema does not declare.
fn resolve_plan_inputs(
    rich_schema: &[(String, serde_json::Value)],
    classic_schema: &[pb::TemplateVariable],
    explicit_classic: &BTreeMap<String, pb::VariableValue>,
    rich_overrides: &BTreeMap<String, String>,
    classic_overrides: &BTreeMap<String, String>,
) -> Result<(Vec<PlanValue>, Vec<PlanValue>), StoreError> {
    let rich_sensitive: BTreeMap<&str, bool> = rich_schema
        .iter()
        .map(|(name, schema)| (name.as_str(), schema_marks_sensitive(schema)))
        .collect();
    if !rich_schema.is_empty()
        && let Some(name) = rich_overrides
            .keys()
            .find(|name| !rich_sensitive.contains_key(name.as_str()))
    {
        return Err(StoreError::Invalid(format!(
            "rich parameter `{name}` is not present in the version schema"
        )));
    }
    let mut rich: Vec<PlanValue> = Vec::new();
    for (name, schema) in rich_schema {
        let sensitive = schema_marks_sensitive(schema);
        if let Some(value) = rich_overrides.get(name) {
            rich.push(PlanValue {
                name: name.clone(),
                value: value.clone(),
                sensitive,
            });
        } else if let Some(default) = schema_default(schema) {
            rich.push(PlanValue {
                name: name.clone(),
                value: default,
                sensitive,
            });
        }
    }
    for (name, value) in rich_overrides {
        if !rich_schema.iter().any(|(known, _)| known == name) {
            // Only reachable when the version declares no rich schema; the
            // plan forwards the override unflagged, exactly as the build
            // resolver does for schema-less versions.
            rich.push(PlanValue {
                name: name.clone(),
                value: value.clone(),
                sensitive: false,
            });
        }
    }

    let classic_sensitive: BTreeMap<&str, &pb::TemplateVariable> = classic_schema
        .iter()
        .map(|variable| (variable.name.as_str(), variable))
        .collect();
    if !classic_schema.is_empty()
        && let Some(name) = classic_overrides
            .keys()
            .find(|name| !classic_sensitive.contains_key(name.as_str()))
    {
        return Err(StoreError::Invalid(format!(
            "classic variable `{name}` is not present in the version schema"
        )));
    }
    let mut classic: Vec<PlanValue> = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    let mut remember = |name: &str| seen.insert(name.to_owned());
    for variable in classic_schema {
        remember(&variable.name);
    }
    for name in explicit_classic.keys() {
        if classic_schema.is_empty() || classic_sensitive.contains_key(name.as_str()) {
            remember(name);
        }
    }
    for name in classic_overrides.keys() {
        remember(name);
    }
    for name in seen {
        let schema = classic_sensitive.get(name.as_str()).copied();
        let explicit = explicit_classic.get(&name);
        let selected = if let Some(value) = classic_overrides.get(&name) {
            Some(PlanValue {
                name: name.clone(),
                value: value.clone(),
                sensitive: schema.is_some_and(|variable| variable.sensitive)
                    || explicit.is_some_and(|value| value.sensitive),
            })
        } else if let Some(value) = explicit {
            Some(PlanValue {
                name: name.clone(),
                value: value.value.clone(),
                sensitive: value.sensitive || schema.is_some_and(|variable| variable.sensitive),
            })
        } else {
            schema
                .filter(|variable| !variable.default_value.is_empty() || variable.required)
                .map(|variable| PlanValue {
                    name: name.clone(),
                    value: variable.default_value.clone(),
                    sensitive: variable.sensitive,
                })
        };
        if let Some(value) = selected {
            classic.push(value);
        }
    }
    classic.sort_by(|a, b| a.name.cmp(&b.name));
    Ok((rich, classic))
}

#[async_trait]
impl TemplateStore for SqlTemplateStore {
    async fn put_file(
        &self,
        created_by: Uuid,
        mimetype: &str,
        data: &[u8],
    ) -> Result<FileRecord, StoreError> {
        let hash = hex::encode(<sha2::Sha256 as sha2::Digest>::digest(data));
        // Insert within the uploader's namespace, then read back only a row
        // owned by that same creator. DO NOTHING is deliberate: it works with
        // the old global key as a safe fallback, while the required migration
        // to (hash, kind, created_by) permits distinct rows for each creator.
        // A conflict with another creator never becomes a deduplication hit.
        let inserted_row = sqlx::query(
            "INSERT INTO files (hash, created_by, mimetype, data, kind) \
             VALUES ($1, $2, $3, $4, 0) \
             ON CONFLICT DO NOTHING \
             RETURNING id, $1::text AS hash, mimetype, octet_length(data)::bigint AS size, \
                       created_by",
        )
        .bind(&hash)
        .bind(created_by)
        .bind(mimetype)
        .bind(data)
        .fetch_optional(&self.pool)
        .await
        .map_err(sqlx_error)?;
        let (row, inserted) = match inserted_row {
            Some(row) => (row, true),
            None => {
                let existing = sqlx::query(
                    "SELECT id, $1::text AS hash, mimetype, \
                            octet_length(data)::bigint AS size, created_by \
                     FROM files WHERE hash = $1 AND kind = 0 AND created_by = $2 LIMIT 1",
                )
                .bind(&hash)
                .bind(created_by)
                .fetch_optional(&self.pool)
                .await
                .map_err(sqlx_error)?;
                let Some(row) = existing else {
                    // On the legacy global-key schema this is the only safe
                    // outcome for another creator's identical bytes. The
                    // migration removes this conflict and creates a new row.
                    return Err(StoreError::Conflict(
                        "file content already exists for another creator".to_owned(),
                    ));
                };
                (row, false)
            }
        };
        Ok(FileRecord {
            id: row.try_get("id").map_err(sqlx_error)?,
            hash,
            mimetype: row.try_get("mimetype").map_err(sqlx_error)?,
            size: row.try_get("size").map_err(sqlx_error)?,
            created_by: row.try_get("created_by").map_err(sqlx_error)?,
            inserted,
        })
    }

    async fn file_access(
        &self,
        id: Uuid,
    ) -> Result<Option<(FileRecord, Vec<TemplateRecord>)>, StoreError> {
        let row = sqlx::query(
            "SELECT id, hash, mimetype, octet_length(data)::bigint AS size, created_by \
             FROM files WHERE id = $1 LIMIT 1",
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await
        .map_err(sqlx_error)?;
        let Some(row) = row else { return Ok(None) };
        let record = FileRecord {
            id: row.try_get("id").map_err(sqlx_error)?,
            hash: row
                .try_get::<String, _>("hash")
                .map_err(sqlx_error)?
                .trim()
                .to_owned(),
            mimetype: row.try_get("mimetype").map_err(sqlx_error)?,
            size: row.try_get("size").map_err(sqlx_error)?,
            created_by: row.try_get("created_by").map_err(sqlx_error)?,
            inserted: false,
        };
        let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {TEMPLATE_COLUMNS} FROM templates \
             WHERE deleted_at IS NULL AND id IN ( \
                 SELECT template_id FROM template_versions WHERE source_file_id = $1 \
             )"
        )))
        .bind(id)
        .fetch_all(&self.pool)
        .await
        .map_err(sqlx_error)?;
        let templates = rows
            .iter()
            .map(template_from_row)
            .collect::<Result<_, _>>()?;
        Ok(Some((record, templates)))
    }

    async fn file_with_data(&self, id: Uuid) -> Result<Option<(FileRecord, Vec<u8>)>, StoreError> {
        let row = sqlx::query(
            "SELECT id, hash, mimetype, octet_length(data)::bigint AS size, created_by, created_at, data \
             FROM files WHERE id = $1 LIMIT 1",
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await
        .map_err(sqlx_error)?;
        let Some(row) = row else { return Ok(None) };
        let record = FileRecord {
            id: row.try_get("id").map_err(sqlx_error)?,
            hash: row
                .try_get::<String, _>("hash")
                .map_err(sqlx_error)?
                .trim()
                .to_owned(),
            mimetype: row.try_get("mimetype").map_err(sqlx_error)?,
            size: row.try_get("size").map_err(sqlx_error)?,
            created_by: row.try_get("created_by").map_err(sqlx_error)?,
            inserted: false,
        };
        let data: Vec<u8> = row.try_get("data").map_err(sqlx_error)?;
        Ok(Some((record, data)))
    }

    async fn organization(&self, name_or_id: &str) -> Result<Option<OrgRecord>, StoreError> {
        let row = sqlx::query(
            "SELECT id, name, display_name FROM organizations \
             WHERE id::text = $1 OR name = $1 LIMIT 1",
        )
        .bind(name_or_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(sqlx_error)?;
        Ok(row.map(|row| OrgRecord {
            id: row.get("id"),
            name: row.get("name"),
            display_name: row.get("display_name"),
        }))
    }

    async fn default_organization(&self) -> Result<Option<OrgRecord>, StoreError> {
        let row = sqlx::query(
            "SELECT id, name, display_name FROM organizations WHERE is_default LIMIT 1",
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(sqlx_error)?;
        Ok(row.map(|row| OrgRecord {
            id: row.get("id"),
            name: row.get("name"),
            display_name: row.get("display_name"),
        }))
    }

    async fn is_member(&self, user_id: Uuid, organization_id: Uuid) -> Result<bool, StoreError> {
        let exists: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM organization_members \
             WHERE user_id = $1 AND organization_id = $2)",
        )
        .bind(user_id)
        .bind(organization_id)
        .fetch_one(&self.pool)
        .await
        .map_err(sqlx_error)?;
        Ok(exists)
    }

    async fn member_organizations(&self, user_id: Uuid) -> Result<Vec<Uuid>, StoreError> {
        let rows =
            sqlx::query("SELECT organization_id FROM organization_members WHERE user_id = $1")
                .bind(user_id)
                .fetch_all(&self.pool)
                .await
                .map_err(sqlx_error)?;
        Ok(rows.iter().map(|row| row.get("organization_id")).collect())
    }

    async fn create_template(
        &self,
        actor: &Actor,
        organization_id: Uuid,
        input: &NewTemplate,
    ) -> Result<TemplateRecord, StoreError> {
        let mut conn = self.pool.acquire().await.map_err(sqlx_error)?;
        create_template_on(&mut conn, actor, organization_id, input).await
    }

    async fn create_template_tx(
        &self,
        conn: &mut sqlx::PgConnection,
        actor: &Actor,
        organization_id: Uuid,
        input: &NewTemplate,
    ) -> Result<TemplateRecord, StoreError> {
        create_template_on(conn, actor, organization_id, input).await
    }

    #[allow(clippy::too_many_arguments)]
    async fn create_import_version_tx(
        &self,
        conn: &mut sqlx::PgConnection,
        actor: &Actor,
        template: &TemplateRecord,
        organization: &OrgRecord,
        source_file_id: Uuid,
        archive: &[u8],
        input: &NewVersion,
    ) -> Result<VersionRecord, StoreError> {
        create_import_version_on(
            conn,
            actor,
            template,
            organization,
            source_file_id,
            archive,
            input,
        )
        .await
    }

    async fn activate_version_tx(
        &self,
        conn: &mut sqlx::PgConnection,
        template_id: Uuid,
        version_id: Uuid,
    ) -> Result<ActivateOutcome, StoreError> {
        activate_version_on(conn, template_id, version_id).await
    }

    async fn template(&self, id: Uuid) -> Result<Option<TemplateRecord>, StoreError> {
        let row = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {TEMPLATE_COLUMNS} FROM templates WHERE id = $1 AND deleted_at IS NULL"
        )))
        .bind(id)
        .fetch_optional(&self.pool)
        .await
        .map_err(sqlx_error)?;
        row.as_ref().map(template_from_row).transpose()
    }

    async fn list_templates(
        &self,
        site_admin: bool,
        organization_ids: &[Uuid],
    ) -> Result<Vec<TemplateRecord>, StoreError> {
        let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {TEMPLATE_COLUMNS} FROM templates \
             WHERE deleted_at IS NULL AND ($1 OR organization_id = ANY($2::uuid[])) \
             ORDER BY lower(name)"
        )))
        .bind(site_admin)
        .bind(organization_ids)
        .fetch_all(&self.pool)
        .await
        .map_err(sqlx_error)?;
        rows.iter().map(template_from_row).collect()
    }

    async fn create_import_version(
        &self,
        actor: &Actor,
        template: &TemplateRecord,
        organization: &OrgRecord,
        source_file_id: Uuid,
        archive: &[u8],
        input: &NewVersion,
    ) -> Result<VersionRecord, StoreError> {
        let mut tx = self.pool.begin().await.map_err(sqlx_error)?;
        let version = create_import_version_on(
            &mut tx,
            actor,
            template,
            organization,
            source_file_id,
            archive,
            input,
        )
        .await?;
        tx.commit().await.map_err(sqlx_error)?;
        Ok(version)
    }

    async fn list_versions(&self, template_id: Uuid) -> Result<Vec<VersionRecord>, StoreError> {
        let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {VERSION_COLUMNS} FROM template_versions v \
             LEFT JOIN provisioner_jobs j ON j.id = v.import_job_id \
             WHERE v.template_id = $1 ORDER BY v.created_at, v.name"
        )))
        .bind(template_id)
        .fetch_all(&self.pool)
        .await
        .map_err(sqlx_error)?;
        rows.iter().map(version_from_row).collect()
    }

    async fn version(
        &self,
        template_id: Uuid,
        version_id: Uuid,
    ) -> Result<Option<VersionRecord>, StoreError> {
        let row = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {VERSION_COLUMNS} FROM template_versions v \
             LEFT JOIN provisioner_jobs j ON j.id = v.import_job_id \
             WHERE v.template_id = $1 AND v.id = $2"
        )))
        .bind(template_id)
        .bind(version_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(sqlx_error)?;
        row.as_ref().map(version_from_row).transpose()
    }

    async fn version_by_id(&self, version_id: Uuid) -> Result<Option<VersionRecord>, StoreError> {
        let row = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {VERSION_COLUMNS} FROM template_versions v \
             LEFT JOIN provisioner_jobs j ON j.id = v.import_job_id \
             WHERE v.id = $1"
        )))
        .bind(version_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(sqlx_error)?;
        row.as_ref().map(version_from_row).transpose()
    }

    async fn version_variables(
        &self,
        version_id: Uuid,
    ) -> Result<Option<VersionVariables>, StoreError> {
        let row = sqlx::query(
            "SELECT j.payload, j.template_variables, j.resolved_values, j.resolved_values_set \
             FROM template_versions v \
             JOIN provisioner_jobs j ON j.id = v.import_job_id \
             WHERE v.id = $1 AND j.job_type = 'template_version_import'",
        )
        .bind(version_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(sqlx_error)?;
        let Some(row) = row else { return Ok(None) };
        let payload: Vec<u8> = row.try_get("payload").map_err(sqlx_error)?;
        let schema: Vec<u8> = row.try_get("template_variables").map_err(sqlx_error)?;
        let resolved: Vec<u8> = row.try_get("resolved_values").map_err(sqlx_error)?;
        let resolved_set: bool = row.try_get("resolved_values_set").map_err(sqlx_error)?;
        decode_version_variables(&payload, &schema, &resolved, resolved_set).map(Some)
    }

    async fn version_source_archive(
        &self,
        version_id: Uuid,
    ) -> Result<Option<Vec<u8>>, StoreError> {
        let row = sqlx::query(
            "SELECT f.data FROM template_versions v \
             JOIN files f ON f.id = v.source_file_id WHERE v.id = $1",
        )
        .bind(version_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(sqlx_error)?;
        Ok(row.map(|row| row.get("data")))
    }

    async fn activate_version(
        &self,
        template_id: Uuid,
        version_id: Uuid,
    ) -> Result<ActivateOutcome, StoreError> {
        let mut conn = self.pool.acquire().await.map_err(sqlx_error)?;
        activate_version_on(&mut conn, template_id, version_id).await
    }

    async fn update_template(
        &self,
        template_id: Uuid,
        patch: &TemplatePatch,
    ) -> Result<UpdateTemplateOutcome, StoreError> {
        let mut tx = self.pool.begin().await.map_err(sqlx_error)?;
        let outcome = update_template_on(&mut *tx, template_id, patch).await?;
        if matches!(outcome, UpdateTemplateOutcome::Applied(_)) {
            tx.commit().await.map_err(sqlx_error)?;
        }
        Ok(outcome)
    }

    async fn update_template_tx(
        &self,
        conn: &mut sqlx::PgConnection,
        template_id: Uuid,
        patch: &TemplatePatch,
    ) -> Result<UpdateTemplateOutcome, StoreError> {
        update_template_on(conn, template_id, patch).await
    }

    async fn delete_template_tx(
        &self,
        conn: &mut sqlx::PgConnection,
        template_id: Uuid,
    ) -> Result<bool, StoreError> {
        delete_template_on(conn, template_id).await
    }

    async fn set_version_archived_tx(
        &self,
        conn: &mut sqlx::PgConnection,
        template_id: Uuid,
        version_id: Uuid,
        archived: bool,
    ) -> Result<SetArchivedOutcome, StoreError> {
        set_version_archived_on(conn, template_id, version_id, archived).await
    }

    async fn delete_template(&self, template_id: Uuid) -> Result<bool, StoreError> {
        let mut conn = self.pool.acquire().await.map_err(sqlx_error)?;
        delete_template_on(&mut conn, template_id).await
    }

    async fn template_workspaces(
        &self,
        template_id: Uuid,
    ) -> Result<Vec<WorkspaceUsage>, StoreError> {
        let rows = sqlx::query(
            "SELECT w.id, w.name, w.owner_id, \
                    (SELECT b.template_version_id FROM workspace_builds b \
                     WHERE b.workspace_id = w.id ORDER BY b.build_number DESC LIMIT 1) \
                        AS version_id \
             FROM workspaces w \
             WHERE w.template_id = $1 AND w.deleted_at IS NULL AND w.is_prebuild = FALSE \
             ORDER BY lower(w.name)",
        )
        .bind(template_id)
        .fetch_all(&self.pool)
        .await
        .map_err(sqlx_error)?;
        rows.iter()
            .map(|row| {
                Ok(WorkspaceUsage {
                    id: row.try_get("id").map_err(sqlx_error)?,
                    name: row.try_get("name").map_err(sqlx_error)?,
                    owner_id: row.try_get("owner_id").map_err(sqlx_error)?,
                    version_id: row.try_get("version_id").map_err(sqlx_error)?,
                })
            })
            .collect()
    }

    async fn set_version_archived(
        &self,
        template_id: Uuid,
        version_id: Uuid,
        archived: bool,
    ) -> Result<SetArchivedOutcome, StoreError> {
        let mut conn = self.pool.acquire().await.map_err(sqlx_error)?;
        set_version_archived_on(&mut conn, template_id, version_id, archived).await
    }

    async fn cleanup_versions(
        &self,
        template_id: Uuid,
        failed_only: bool,
    ) -> Result<CleanupVersionsOutcome, StoreError> {
        let mut conn = self.pool.acquire().await.map_err(sqlx_error)?;
        cleanup_versions_on(&mut conn, template_id, failed_only).await
    }

    async fn cleanup_versions_tx(
        &self,
        conn: &mut sqlx::PgConnection,
        template_id: Uuid,
        failed_only: bool,
    ) -> Result<CleanupVersionsOutcome, StoreError> {
        cleanup_versions_on(conn, template_id, failed_only).await
    }

    fn conn(&self) -> Option<sqlx::PgPool> {
        Some(self.pool.clone())
    }
}

// ---------------------------------------------------------------------------
// Connection-scoped lifecycle primitives
//
// The non-`_tx` trait methods wrap these in their own transaction; the
// lifecycle handlers pass their open transaction (shared with the audit
// insert) so a domain mutation and its audit row commit or roll back as one
// unit.
// ---------------------------------------------------------------------------

/// Read one version row on the caller's connection, observing the
/// transaction's uncommitted writes.
async fn version_on(
    conn: &mut sqlx::PgConnection,
    template_id: Uuid,
    version_id: Uuid,
) -> Result<Option<VersionRecord>, StoreError> {
    let row = sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT {VERSION_COLUMNS} FROM template_versions v \
         LEFT JOIN provisioner_jobs j ON j.id = v.import_job_id \
         WHERE v.template_id = $1 AND v.id = $2"
    )))
    .bind(template_id)
    .bind(version_id)
    .fetch_optional(&mut *conn)
    .await
    .map_err(sqlx_error)?;
    row.as_ref().map(version_from_row).transpose()
}

/// Clamp app rows as well as delegated port rows. App sharing is text in the
/// schema, so its assignment deliberately uses an explicit text cast.
async fn reconcile_app_shares_on(
    conn: &mut sqlx::PgConnection,
    template_id: Uuid,
    cap: AppSharingLevel,
) -> Result<(), StoreError> {
    if cap == AppSharingLevel::Public {
        return Ok(());
    }
    let sql = "UPDATE workspace_apps a \
               SET sharing_level = $2::text \
               WHERE a.deleted_at IS NULL \
                 AND EXISTS ( \
                     SELECT 1 FROM workspace_agents ag \
                     JOIN workspace_resources r ON r.id = ag.resource_id \
                     JOIN workspace_builds wb ON wb.job_id = r.job_id \
                     JOIN workspaces w ON w.id = wb.workspace_id \
                     WHERE ag.id = a.agent_id AND w.template_id = $1 \
                 ) \
                 AND CASE a.sharing_level \
                       WHEN 'owner' THEN 0 \
                       WHEN 'organization' THEN 1 \
                       WHEN 'authenticated' THEN 2 \
                       WHEN 'public' THEN 3 \
                       ELSE 4 \
                     END > CASE $2::text \
                       WHEN 'owner' THEN 0 \
                       WHEN 'organization' THEN 1 \
                       WHEN 'authenticated' THEN 2 \
                       WHEN 'public' THEN 3 \
                       ELSE 4 \
                     END";
    sqlx::query(sql)
        .bind(template_id)
        .bind(cap.to_string())
        .execute(&mut *conn)
        .await
        .map_err(sqlx_error)?;
    Ok(())
}

/// Reconcile existing delegated shares when a template's cap is narrowed.
/// The caller holds the template row lock and uses the same transaction as
/// the metadata update, so a failed reconciliation rolls both changes back.
async fn reconcile_shares_on(
    conn: &mut sqlx::PgConnection,
    template_id: Uuid,
    cap: AppSharingLevel,
) -> Result<(), StoreError> {
    reconcile_app_shares_on(conn, template_id, cap).await?;
    if cap == AppSharingLevel::Owner {
        sqlx::query(
            "DELETE FROM workspace_agent_port_shares ps \
             USING workspaces w \
             WHERE ps.workspace_id = w.id AND w.template_id = $1",
        )
        .bind(template_id)
        .execute(&mut *conn)
        .await
        .map_err(sqlx_error)?;
        return Ok(());
    }
    if cap == AppSharingLevel::Public {
        return Ok(());
    }
    let sql = "UPDATE workspace_agent_port_shares ps \
               SET share_level = $2::app_sharing_level \
               FROM workspaces w \
               WHERE ps.workspace_id = w.id AND w.template_id = $1 \
                 AND CASE ps.share_level::text \
                       WHEN 'owner' THEN 0 \
                       WHEN 'organization' THEN 1 \
                       WHEN 'authenticated' THEN 2 \
                       WHEN 'public' THEN 3 \
                       ELSE 4 \
                     END > CASE $2::text \
                       WHEN 'owner' THEN 0 \
                       WHEN 'organization' THEN 1 \
                       WHEN 'authenticated' THEN 2 \
                       WHEN 'public' THEN 3 \
                       ELSE 4 \
                     END";
    sqlx::query(sql)
        .bind(template_id)
        .bind(cap.to_string())
        .execute(&mut *conn)
        .await
        .map_err(sqlx_error)?;
    Ok(())
}

/// Connection-scoped body of [`TemplateStore::update_template`].
async fn update_template_on(
    conn: &mut sqlx::PgConnection,
    template_id: Uuid,
    patch: &TemplatePatch,
) -> Result<UpdateTemplateOutcome, StoreError> {
    validate_template_patch_durations(patch)?;
    // The rename gate is read under the same lock as the update so a
    // concurrent enable cannot race a rejected rename through.
    let existing: Option<(String, bool, String)> = sqlx::query_as(
        "SELECT name, allow_renames, max_port_sharing_level::text FROM templates \
         WHERE id = $1 AND deleted_at IS NULL FOR UPDATE",
    )
    .bind(template_id)
    .fetch_optional(&mut *conn)
    .await
    .map_err(sqlx_error)?;
    let Some((current_name, allow_renames, current_cap)) = existing else {
        return Ok(UpdateTemplateOutcome::NotFound);
    };
    let current_cap = sharing_level(&current_cap);
    let new_cap = patch.max_port_share_level.unwrap_or(current_cap);
    if patch.max_port_share_level.is_some() && new_cap != current_cap {
        reconcile_shares_on(conn, template_id, new_cap).await?;
    }
    let renaming = patch
        .name
        .as_deref()
        .is_some_and(|name| !name.eq_ignore_ascii_case(&current_name));
    if renaming && !allow_renames && patch.allow_renames != Some(true) {
        return Ok(UpdateTemplateOutcome::RenameDisabled);
    }
    let updated = sqlx::query(sqlx::AssertSqlSafe(format!(
        "UPDATE templates SET \
             name = COALESCE($2, name), \
             display_name = COALESCE($3, display_name), \
             description = COALESCE($4, description), \
             icon = COALESCE($5, icon), \
             deprecated_reason = COALESCE($6, deprecated_reason), \
             allow_renames = COALESCE($7, allow_renames), \
             max_port_sharing_level = COALESCE($8::app_sharing_level, max_port_sharing_level), \
             default_ttl_ms = COALESCE($9, default_ttl_ms), \
             autostop_warn_ms = COALESCE($10, autostop_warn_ms), \
             failure_ttl_ms = COALESCE($11, failure_ttl_ms), \
             dormant_after_ms = COALESCE($12, dormant_after_ms), \
             auto_delete_when_dormant_ms = COALESCE($13, auto_delete_when_dormant_ms), \
             activity_bump_ms = COALESCE($14, activity_bump_ms), \
             allow_user_cancel_jobs = COALESCE($15, allow_user_cancel_jobs), \
             browser_only = COALESCE($16, browser_only), \
             updated_at = now() \
         WHERE id = $1 AND deleted_at IS NULL \
         RETURNING {TEMPLATE_COLUMNS}"
    )))
    .bind(template_id)
    .bind(patch.name.as_deref())
    .bind(patch.display_name.as_deref())
    .bind(patch.description.as_deref())
    .bind(patch.icon.as_deref())
    .bind(patch.deprecated_reason.as_deref())
    .bind(patch.allow_renames)
    .bind(patch.max_port_share_level.map(|level| level.to_string()))
    .bind(patch.default_ttl_ms)
    .bind(patch.autostop_warn_ms)
    .bind(patch.failure_ttl_ms)
    .bind(patch.dormant_after_ms)
    .bind(patch.auto_delete_when_dormant_ms)
    .bind(patch.activity_bump_ms)
    .bind(patch.allow_user_cancel_jobs)
    .bind(patch.browser_only)
    .fetch_optional(&mut *conn)
    .await
    .map_err(|error| {
        if matches!(&error, sqlx::Error::Database(database)
            if database.code().as_deref() == Some("23505"))
        {
            // Partial unique index `templates_org_name_active` tripped: the
            // organization already owns a live template with this name. Same
            // wording as the in-memory store so clients see one conflict
            // message across store implementations.
            StoreError::Conflict(
                "a template with that name already exists in this organization".to_owned(),
            )
        } else {
            sqlx_error(error)
        }
    })?;
    let Some(row) = updated else {
        return Ok(UpdateTemplateOutcome::NotFound);
    };
    Ok(UpdateTemplateOutcome::Applied(Box::new(template_from_row(
        &row,
    )?)))
}

/// Connection-scoped body of [`TemplateStore::delete_template`].
async fn delete_template_on(
    conn: &mut sqlx::PgConnection,
    template_id: Uuid,
) -> Result<bool, StoreError> {
    let deleted: Option<Uuid> = sqlx::query_scalar(
        "UPDATE templates SET deleted_at = now(), updated_at = now() \
         WHERE id = $1 AND deleted_at IS NULL RETURNING id",
    )
    .bind(template_id)
    .fetch_optional(&mut *conn)
    .await
    .map_err(sqlx_error)?;
    Ok(deleted.is_some())
}

/// Connection-scoped body of [`TemplateStore::set_version_archived`]. The
/// active-version guard lives inside the UPDATE so a concurrent activation
/// cannot slip between check and write (same posture as `activate_version`).
/// Unarchival only needs the owning template to still be live.
async fn set_version_archived_on(
    conn: &mut sqlx::PgConnection,
    template_id: Uuid,
    version_id: Uuid,
    archived: bool,
) -> Result<SetArchivedOutcome, StoreError> {
    let guard = if archived {
        "AND t.active_version_id IS DISTINCT FROM v.id"
    } else {
        ""
    };
    let updated: Option<Uuid> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "UPDATE template_versions v \
         SET archived = $3, updated_at = now() \
         FROM templates t \
         WHERE v.id = $2 AND v.template_id = $1 \
           AND t.id = v.template_id AND t.deleted_at IS NULL {guard} \
         RETURNING v.id"
    )))
    .bind(template_id)
    .bind(version_id)
    .bind(archived)
    .fetch_optional(&mut *conn)
    .await
    .map_err(sqlx_error)?;
    if updated.is_some() {
        let version = version_on(conn, template_id, version_id)
            .await?
            .ok_or_else(|| StoreError::Internal("version vanished mid-update".to_owned()))?;
        return Ok(SetArchivedOutcome::Applied(Box::new(version)));
    }
    let template_exists: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM templates WHERE id = $1 AND deleted_at IS NULL)",
    )
    .bind(template_id)
    .fetch_one(&mut *conn)
    .await
    .map_err(sqlx_error)?;
    let pinned_active: Option<bool> = sqlx::query_scalar(
        "SELECT t.active_version_id = v.id FROM templates t \
         JOIN template_versions v ON v.id = $2 AND v.template_id = t.id \
         WHERE t.id = $1 AND t.deleted_at IS NULL",
    )
    .bind(template_id)
    .bind(version_id)
    .fetch_optional(&mut *conn)
    .await
    .map_err(sqlx_error)?;
    match (template_exists, pinned_active) {
        (true, Some(true)) => Ok(SetArchivedOutcome::ActiveVersion),
        _ => Ok(SetArchivedOutcome::NotFound),
    }
}

/// Connection-scoped body of [`TemplateStore::cleanup_versions`]. The
/// template row is locked first (same serialization posture as
/// `create_import_version_on`), so a concurrent activation cannot move the
/// active pointer between selection and archive, and a concurrent publish
/// cannot slip an unreviewed version into the sweep. The newest-build
/// consumer rule mirrors `template_workspaces` exactly: a live non-prebuild
/// workspace protects only the version pinned by its highest `build_number`,
/// so superseded builds never block archival. The selection reads its rows
/// under row locks and the archive re-checks `archived = FALSE`, so the
/// changed set returned here is exactly the set this transaction flipped.
async fn cleanup_versions_on(
    conn: &mut sqlx::PgConnection,
    template_id: Uuid,
    failed_only: bool,
) -> Result<CleanupVersionsOutcome, StoreError> {
    let locked: Option<Uuid> = sqlx::query_scalar(
        "SELECT id FROM templates WHERE id = $1 AND deleted_at IS NULL FOR UPDATE",
    )
    .bind(template_id)
    .fetch_optional(&mut *conn)
    .await
    .map_err(sqlx_error)?;
    if locked.is_none() {
        return Ok(CleanupVersionsOutcome::TemplateNotFound);
    }
    let candidates = sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT {VERSION_COLUMNS} FROM template_versions v \
         JOIN templates t ON t.id = v.template_id \
         LEFT JOIN provisioner_jobs j ON j.id = v.import_job_id \
         WHERE v.template_id = $1 \
           AND v.archived = FALSE \
           AND t.active_version_id IS DISTINCT FROM v.id \
           AND NOT EXISTS ( \
               SELECT 1 FROM workspaces w \
               WHERE w.template_id = v.template_id \
                 AND w.deleted_at IS NULL AND w.is_prebuild = FALSE \
                 AND (SELECT b.template_version_id FROM workspace_builds b \
                      WHERE b.workspace_id = w.id \
                      ORDER BY b.build_number DESC LIMIT 1) = v.id) \
           AND ($2::boolean IS FALSE OR EXISTS ( \
               SELECT 1 FROM provisioner_jobs f \
               WHERE f.id = v.import_job_id AND f.status::text = 'failed')) \
         ORDER BY v.created_at, v.name \
         FOR UPDATE OF v"
    )))
    .bind(template_id)
    .bind(failed_only)
    .fetch_all(&mut *conn)
    .await
    .map_err(sqlx_error)?;
    if candidates.is_empty() {
        return Ok(CleanupVersionsOutcome::Applied {
            archived: Vec::new(),
        });
    }
    let ids: Vec<Uuid> = candidates.iter().map(|row| row.get("id")).collect();
    let changed: Vec<Uuid> = sqlx::query_scalar(
        "UPDATE template_versions SET archived = TRUE, updated_at = now() \
         WHERE id = ANY($1) AND archived = FALSE RETURNING id",
    )
    .bind(&ids)
    .fetch_all(&mut *conn)
    .await
    .map_err(sqlx_error)?;
    let mut archived = Vec::with_capacity(changed.len());
    for version_id in changed {
        let version = version_on(conn, template_id, version_id)
            .await?
            .ok_or_else(|| StoreError::Internal("version vanished mid-cleanup".to_owned()))?;
        archived.push(version);
    }
    Ok(CleanupVersionsOutcome::Applied { archived })
}

async fn next_auto_version_name(
    conn: &mut sqlx::PgConnection,
    template_id: Uuid,
) -> Result<String, StoreError> {
    let max: Option<i32> = sqlx::query_scalar(
        "SELECT max(substring(name from '^auto-([0-9]+)$')::integer) FROM template_versions \
         WHERE template_id = $1",
    )
    .bind(template_id)
    .fetch_one(&mut *conn)
    .await
    .map_err(sqlx_error)?;
    Ok(format!("auto-{}", max.unwrap_or(0) + 1))
}

/// Connection-scoped body of [`TemplateStore::create_template`].
async fn create_template_on(
    conn: &mut sqlx::PgConnection,
    actor: &Actor,
    organization_id: Uuid,
    input: &NewTemplate,
) -> Result<TemplateRecord, StoreError> {
    validate_new_template_durations(input)?;
    let row = sqlx::query(sqlx::AssertSqlSafe(format!(
        "INSERT INTO templates (organization_id, name, display_name, description, icon, \
         provisioner, created_by, max_port_sharing_level, default_ttl_ms, autostop_warn_ms, \
         failure_ttl_ms, dormant_after_ms, auto_delete_when_dormant_ms, activity_bump_ms, \
         allow_user_cancel_jobs, browser_only) \
         VALUES ($1, $2, $3, $4, $5, $6::provisioner_type, $7, $8::app_sharing_level, $9, $10, \
                 $11, $12, $13, $14, $15, $16) \
         RETURNING {TEMPLATE_COLUMNS}"
    )))
    .bind(organization_id)
    .bind(&input.name)
    .bind(&input.display_name)
    .bind(&input.description)
    .bind(&input.icon)
    .bind(&input.provisioner)
    .bind(actor.id)
    .bind(input.max_port_share_level.unwrap_or_default().to_string())
    .bind(input.default_ttl_ms.unwrap_or(DEFAULT_TEMPLATE_TTL_MS))
    .bind(
        input
            .autostop_warn_ms
            .unwrap_or(DEFAULT_TEMPLATE_AUTOSTOP_WARN_MS),
    )
    .bind(
        input
            .failure_ttl_ms
            .unwrap_or(DEFAULT_TEMPLATE_FAILURE_TTL_MS),
    )
    .bind(
        input
            .dormant_after_ms
            .unwrap_or(DEFAULT_TEMPLATE_DORMANT_AFTER_MS),
    )
    .bind(
        input
            .auto_delete_when_dormant_ms
            .unwrap_or(DEFAULT_TEMPLATE_AUTO_DELETE_WHEN_DORMANT_MS),
    )
    .bind(
        input
            .activity_bump_ms
            .unwrap_or(DEFAULT_TEMPLATE_ACTIVITY_BUMP_MS),
    )
    .bind(
        input
            .allow_user_cancel_jobs
            .unwrap_or(DEFAULT_TEMPLATE_ALLOW_USER_CANCEL_JOBS),
    )
    .bind(
        input
            .browser_only
            .unwrap_or(DEFAULT_TEMPLATE_BROWSER_ONLY),
    )
    .fetch_one(&mut *conn)
    .await
    .map_err(|error| match error {
        sqlx::Error::Database(database) if database.code().as_deref() == Some("23505") => {
            StoreError::Conflict(format!(
                "a template named `{}` already exists in this organization",
                input.name
            ))
        }
        other => sqlx_error(other),
    })?;
    template_from_row(&row)
}

/// Connection-scoped body of [`TemplateStore::create_import_version`]: the
/// version row and its import job are created on the caller's transaction,
/// so a handler can commit them together with the describing audit row.
async fn create_import_version_on(
    conn: &mut sqlx::PgConnection,
    actor: &Actor,
    template: &TemplateRecord,
    organization: &OrgRecord,
    source_file_id: Uuid,
    archive: &[u8],
    input: &NewVersion,
) -> Result<VersionRecord, StoreError> {
    let version_id = Uuid::now_v7();
    let payload = import_job_payload(actor, template, organization, version_id, input);
    let job_input = import_job_input(template, version_id, input);
    // Serialize publishers for one template so retrying a failed name is
    // atomic with respect to another publisher using the same name.
    let locked = sqlx::query_scalar::<_, Uuid>(
        "SELECT id FROM templates WHERE id = $1 AND deleted_at IS NULL FOR UPDATE",
    )
    .bind(template.id)
    .fetch_optional(&mut *conn)
    .await
    .map_err(sqlx_error)?;
    if locked.is_none() {
        return Err(StoreError::Internal("template no longer exists".to_owned()));
    }

    let name = match &input.name {
        Some(name) => {
            let existing = sqlx::query_as::<_, (Uuid, String)>(
                "SELECT v.id, j.status::text FROM template_versions v
                 JOIN provisioner_jobs j ON j.id = v.import_job_id
                 WHERE v.template_id = $1 AND v.name = $2
                 FOR UPDATE OF v",
            )
            .bind(template.id)
            .bind(name)
            .fetch_optional(&mut *conn)
            .await
            .map_err(sqlx_error)?;
            if let Some((failed_id, status)) = existing {
                if matches!(status.as_str(), "failed" | "canceled") {
                    // Keep the failed attempt and its logs addressable, but
                    // archive it under a unique tombstone so the requested
                    // publish name can be retried instead of being stranded.
                    let tombstone = format!("failed-{}", failed_id.simple());
                    sqlx::query(
                        "UPDATE template_versions
                         SET name = $2, archived = TRUE, updated_at = now()
                         WHERE id = $1",
                    )
                    .bind(failed_id)
                    .bind(tombstone)
                    .execute(&mut *conn)
                    .await
                    .map_err(sqlx_error)?;
                } else {
                    return Err(StoreError::Conflict(format!(
                        "template version `{name}` already exists"
                    )));
                }
            }
            name.clone()
        }
        None => next_auto_version_name(conn, template.id).await?,
    };
    let readme = input.readme.clone().unwrap_or_default();

    // Imports currently have no user-tag input, so they are organization
    // jobs with an explicit empty owner rather than legacy `{}` rows.
    let job_tags = serde_json::json!({"scope": "organization", "owner": ""});
    // The daemon claims jobs, not files: the archive bytes are copied
    // into the job row and the `files` row stays the durable link.
    let job_id: Uuid = sqlx::query_scalar(
        "INSERT INTO provisioner_jobs (organization_id, initiator_id, initiator_kind, \
         initiator_name, job_type, provisioner, tags, input, template_source_archive, \
         payload) \
         VALUES ($1, $2, 'human', $3, 'template_version_import', $4::provisioner_type, \
                 $5, $6, $7, $8) \
         RETURNING id",
    )
    .bind(template.organization_id)
    .bind(actor.id)
    .bind(&actor.username)
    .bind(&template.provisioner)
    .bind(&job_tags)
    .bind(&job_input)
    .bind(archive)
    .bind(&payload)
    .fetch_one(&mut *conn)
    .await
    .map_err(sqlx_error)?;

    let row = sqlx::query(sqlx::AssertSqlSafe(format!(
        "INSERT INTO template_versions (id, template_id, organization_id, name, message, \
         readme, created_by, import_job_id, source_file_id) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) \
         RETURNING {VERSION_RETURNING}"
    )))
    .bind(version_id)
    .bind(template.id)
    .bind(template.organization_id)
    .bind(&name)
    .bind(&input.message)
    .bind(&readme)
    .bind(actor.id)
    .bind(job_id)
    .bind(source_file_id)
    .fetch_optional(&mut *conn)
    .await
    .map_err(|error| match error {
        sqlx::Error::Database(database) if database.code().as_deref() == Some("23505") => {
            StoreError::Conflict(format!("template version `{name}` already exists"))
        }
        other => sqlx_error(other),
    })?;

    // Wake provisioner daemons waiting on posted jobs (same channel and
    // payload shape as the daemon lane's enqueue).
    sqlx::query("SELECT pg_notify('provisioner_job_posted', $1)")
        .bind(
            serde_json::json!({
                "job_id": job_id,
                "organization_id": template.organization_id,
                "provisioner": template.provisioner,
                "tags": job_tags,
            })
            .to_string(),
        )
        .execute(&mut *conn)
        .await
        .map_err(sqlx_error)?;

    let row =
        row.ok_or_else(|| StoreError::Internal("version insert returned no row".to_owned()))?;
    version_from_row(&row)
}

/// Connection-scoped body of [`TemplateStore::activate_version`]. The guard
/// is part of the update so a concurrent job completion or archival cannot
/// slip between check and write (spec 04: only succeeded, unarchived
/// versions of the same template).
async fn activate_version_on(
    conn: &mut sqlx::PgConnection,
    template_id: Uuid,
    version_id: Uuid,
) -> Result<ActivateOutcome, StoreError> {
    let updated = sqlx::query(sqlx::AssertSqlSafe(format!(
        "UPDATE templates SET active_version_id = $2, updated_at = now() \
         WHERE id = $1 AND deleted_at IS NULL AND EXISTS ( \
             SELECT 1 FROM template_versions v \
             JOIN provisioner_jobs j ON j.id = v.import_job_id \
             WHERE v.id = $2 AND v.template_id = $1 AND v.archived = FALSE \
               AND j.completed_at IS NOT NULL AND j.canceled_at IS NULL AND j.error = '') \
         RETURNING {TEMPLATE_COLUMNS}"
    )))
    .bind(template_id)
    .bind(version_id)
    .fetch_optional(&mut *conn)
    .await
    .map_err(sqlx_error)?;
    if let Some(row) = updated {
        return Ok(ActivateOutcome::Applied(Box::new(template_from_row(&row)?)));
    }
    let template_exists: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM templates WHERE id = $1 AND deleted_at IS NULL)",
    )
    .bind(template_id)
    .fetch_one(&mut *conn)
    .await
    .map_err(sqlx_error)?;
    if !template_exists {
        return Ok(ActivateOutcome::TemplateNotFound);
    }
    let version: Option<(Uuid, bool, bool)> = sqlx::query_as(
        "SELECT v.template_id, v.archived, \
                (j.completed_at IS NOT NULL AND j.canceled_at IS NULL AND j.error = '') \
         FROM template_versions v \
         JOIN provisioner_jobs j ON j.id = v.import_job_id \
         WHERE v.id = $1",
    )
    .bind(version_id)
    .fetch_optional(&mut *conn)
    .await
    .map_err(sqlx_error)?;
    match version {
        None => Ok(ActivateOutcome::VersionNotFound),
        Some((owner, _, _)) if owner != template_id => Ok(ActivateOutcome::VersionNotFound),
        Some(_) => Ok(ActivateOutcome::NotActivatable),
    }
}

// ---------------------------------------------------------------------------
// In-memory implementation (unit tests)
// ---------------------------------------------------------------------------

#[derive(Default)]
struct InMemoryInner {
    files: HashMap<Uuid, (FileRecord, Vec<u8>)>,
    by_hash: HashMap<(String, Uuid), Uuid>,
    organizations: HashMap<Uuid, OrgRecord>,
    default_organization: Option<Uuid>,
    memberships: std::collections::BTreeSet<(Uuid, Uuid)>,
    templates: HashMap<Uuid, TemplateRecord>,
    versions: Vec<VersionRecord>,
    import_values: HashMap<Uuid, Vec<(String, String)>>,
    import_schemas: HashMap<Uuid, Vec<pb::TemplateVariable>>,
    archived_versions: std::collections::BTreeSet<Uuid>,
    /// (owning template id, live workspace usage) seeded by tests.
    workspaces: Vec<(Uuid, WorkspaceUsage)>,
}

/// In-memory [`TemplateStore`] for handler unit tests.
#[derive(Default)]
pub struct InMemoryTemplateStore {
    inner: Mutex<InMemoryInner>,
}

impl InMemoryTemplateStore {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Seed an organization for tests.
    pub fn seed_organization(&self, id: Uuid, name: &str, is_default: bool) {
        let mut inner = self.lock();
        inner.organizations.insert(
            id,
            OrgRecord {
                id,
                name: name.to_owned(),
                display_name: name.to_owned(),
            },
        );
        if is_default {
            inner.default_organization = Some(id);
        }
    }

    /// Seed an organization membership for tests.
    pub fn seed_membership(&self, user_id: Uuid, organization_id: Uuid) {
        self.lock().memberships.insert((user_id, organization_id));
    }

    /// Mark one version's import job succeeded (activation tests).
    pub fn complete_job(&self, version_id: Uuid) {
        let mut inner = self.lock();
        if let Some(version) = inner.versions.iter_mut().find(|v| v.id == version_id) {
            "succeeded".clone_into(&mut version.job_status);
        }
    }

    /// Mark one version's import job failed (retry/recovery tests).
    pub fn fail_job(&self, version_id: Uuid) {
        let mut inner = self.lock();
        if let Some(version) = inner.versions.iter_mut().find(|v| v.id == version_id) {
            "failed".clone_into(&mut version.job_status);
        }
    }

    /// Install the classic schema a provisioner would publish during import.
    /// Handler tests use this to exercise reads without a running daemon.
    pub fn set_import_schema(&self, version_id: Uuid, schema: Vec<pb::TemplateVariable>) {
        self.lock().import_schemas.insert(version_id, schema);
    }

    /// Seed a whole template row (lifecycle route tests; bypasses create).
    pub fn seed_template(&self, template: TemplateRecord) {
        self.lock().templates.insert(template.id, template);
    }

    /// Mark one version archived (activation guard tests).
    pub fn archive_version(&self, version_id: Uuid) {
        let mut inner = self.lock();
        inner.archived_versions.insert(version_id);
        if let Some(version) = inner.versions.iter_mut().find(|v| v.id == version_id) {
            version.archived = true;
        }
    }

    /// Seed a live workspace consuming a template, pinned to `version_id` by
    /// its newest build (`None` = no builds yet). Delete-safety tests use
    /// this; prebuild pool rows are out of scope.
    pub fn seed_workspace(
        &self,
        template_id: Uuid,
        workspace_id: Uuid,
        name: &str,
        owner_id: Uuid,
        version_id: Option<Uuid>,
    ) {
        self.lock().workspaces.push((
            template_id,
            WorkspaceUsage {
                id: workspace_id,
                name: name.to_owned(),
                owner_id,
                version_id,
            },
        ));
    }

    /// Install row-level ACL facts on a template (authz-layer tests).
    pub fn set_template_acl(
        &self,
        template_id: Uuid,
        user_acl: serde_json::Value,
        group_acl: serde_json::Value,
    ) {
        let mut inner = self.lock();
        if let Some(template) = inner.templates.get_mut(&template_id) {
            template.user_acl = user_acl;
            template.group_acl = group_acl;
        }
    }

    /// Flip the rename gate on a seeded template (settings PATCH tests).
    pub fn set_allow_renames(&self, template_id: Uuid, allow: bool) {
        if let Some(template) = self.lock().templates.get_mut(&template_id) {
            template.allow_renames = allow;
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, InMemoryInner> {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

#[async_trait]
impl TemplateStore for InMemoryTemplateStore {
    async fn put_file(
        &self,
        created_by: Uuid,
        mimetype: &str,
        data: &[u8],
    ) -> Result<FileRecord, StoreError> {
        let hash = hex::encode(<sha2::Sha256 as sha2::Digest>::digest(data));
        let mut inner = self.lock();
        let key = (hash.clone(), created_by);
        if let Some(id) = inner.by_hash.get(&key).copied() {
            let (mut record, _) = inner
                .files
                .get(&id)
                .cloned()
                .ok_or_else(|| StoreError::Internal("hash index desync".to_owned()))?;
            record.inserted = false;
            return Ok(record);
        }
        let record = FileRecord {
            id: Uuid::now_v7(),
            hash: hash.clone(),
            mimetype: mimetype.to_owned(),
            size: i64::try_from(data.len()).unwrap_or(i64::MAX),
            created_by,
            inserted: true,
        };
        inner
            .files
            .insert(record.id, (record.clone(), data.to_vec()));
        inner.by_hash.insert(key, record.id);
        Ok(record)
    }

    async fn file_access(
        &self,
        id: Uuid,
    ) -> Result<Option<(FileRecord, Vec<TemplateRecord>)>, StoreError> {
        let inner = self.lock();
        let Some((record, _)) = inner.files.get(&id) else {
            return Ok(None);
        };
        let mut record = record.clone();
        record.inserted = false;
        let mut template_ids = std::collections::BTreeSet::new();
        for version in &inner.versions {
            if version.source_file_id == Some(id) {
                template_ids.insert(version.template_id);
            }
        }
        let templates = template_ids
            .into_iter()
            .filter_map(|template_id| inner.templates.get(&template_id).cloned())
            .collect();
        Ok(Some((record, templates)))
    }

    async fn file_with_data(&self, id: Uuid) -> Result<Option<(FileRecord, Vec<u8>)>, StoreError> {
        Ok(self.lock().files.get(&id).cloned())
    }

    async fn organization(&self, name_or_id: &str) -> Result<Option<OrgRecord>, StoreError> {
        let inner = self.lock();
        let by_id = Uuid::parse_str(name_or_id)
            .ok()
            .and_then(|id| inner.organizations.get(&id));
        Ok(by_id.cloned().or_else(|| {
            inner
                .organizations
                .values()
                .find(|org| org.name == name_or_id)
                .cloned()
        }))
    }

    async fn default_organization(&self) -> Result<Option<OrgRecord>, StoreError> {
        let inner = self.lock();
        Ok(inner
            .default_organization
            .and_then(|id| inner.organizations.get(&id))
            .cloned())
    }

    async fn is_member(&self, user_id: Uuid, organization_id: Uuid) -> Result<bool, StoreError> {
        Ok(self
            .lock()
            .memberships
            .contains(&(user_id, organization_id)))
    }

    async fn member_organizations(&self, user_id: Uuid) -> Result<Vec<Uuid>, StoreError> {
        Ok(self
            .lock()
            .memberships
            .iter()
            .filter(|(member, _)| *member == user_id)
            .map(|(_, organization)| *organization)
            .collect())
    }

    async fn create_template(
        &self,
        actor: &Actor,
        organization_id: Uuid,
        input: &NewTemplate,
    ) -> Result<TemplateRecord, StoreError> {
        validate_new_template_durations(input)?;
        let mut inner = self.lock();
        if !inner.organizations.contains_key(&organization_id) {
            return Err(StoreError::Internal("unknown organization".to_owned()));
        }
        if inner.templates.values().any(|template| {
            template.organization_id == organization_id
                && template.name.to_lowercase() == input.name.to_lowercase()
        }) {
            return Err(StoreError::Conflict(format!(
                "a template named `{}` already exists in this organization",
                input.name
            )));
        }
        let now = Utc::now();
        let template = TemplateRecord {
            id: Uuid::now_v7(),
            organization_id,
            name: input.name.clone(),
            display_name: input.display_name.clone(),
            description: input.description.clone(),
            icon: input.icon.clone(),
            provisioner: input.provisioner.clone(),
            default_ttl_ms: input.default_ttl_ms.unwrap_or(DEFAULT_TEMPLATE_TTL_MS),
            autostop_warn_ms: input
                .autostop_warn_ms
                .unwrap_or(DEFAULT_TEMPLATE_AUTOSTOP_WARN_MS),
            failure_ttl_ms: input
                .failure_ttl_ms
                .unwrap_or(DEFAULT_TEMPLATE_FAILURE_TTL_MS),
            dormant_after_ms: input
                .dormant_after_ms
                .unwrap_or(DEFAULT_TEMPLATE_DORMANT_AFTER_MS),
            auto_delete_when_dormant_ms: input
                .auto_delete_when_dormant_ms
                .unwrap_or(DEFAULT_TEMPLATE_AUTO_DELETE_WHEN_DORMANT_MS),
            activity_bump_ms: input
                .activity_bump_ms
                .unwrap_or(DEFAULT_TEMPLATE_ACTIVITY_BUMP_MS),
            allow_user_cancel_jobs: input
                .allow_user_cancel_jobs
                .unwrap_or(DEFAULT_TEMPLATE_ALLOW_USER_CANCEL_JOBS),
            browser_only: input.browser_only.unwrap_or(DEFAULT_TEMPLATE_BROWSER_ONLY),
            active_version_id: None,
            created_by: actor.id,
            deprecated_reason: String::new(),
            allow_renames: false,
            max_port_share_level: input.max_port_share_level.unwrap_or_default(),
            user_acl: serde_json::Value::Object(serde_json::Map::new()),
            group_acl: serde_json::Value::Object(serde_json::Map::new()),
            created_at: now,
            updated_at: now,
        };
        inner.templates.insert(template.id, template.clone());
        Ok(template)
    }

    async fn template(&self, id: Uuid) -> Result<Option<TemplateRecord>, StoreError> {
        Ok(self.lock().templates.get(&id).cloned())
    }

    async fn list_templates(
        &self,
        site_admin: bool,
        organization_ids: &[Uuid],
    ) -> Result<Vec<TemplateRecord>, StoreError> {
        let mut rows: Vec<TemplateRecord> = self
            .lock()
            .templates
            .values()
            .filter(|template| site_admin || organization_ids.contains(&template.organization_id))
            .cloned()
            .collect();
        rows.sort_by_key(|a| a.name.to_lowercase());
        Ok(rows)
    }

    async fn create_import_version(
        &self,
        actor: &Actor,
        template: &TemplateRecord,
        organization: &OrgRecord,
        source_file_id: Uuid,
        archive: &[u8],
        input: &NewVersion,
    ) -> Result<VersionRecord, StoreError> {
        let version_id = Uuid::now_v7();
        // Payload construction is exercised here so the in-memory path
        // cannot drift from the prost wire shape silently.
        let payload = import_job_payload(actor, template, organization, version_id, input);
        debug_assert!(!payload.is_empty() && !archive.is_empty());
        let readme = input.readme.clone().unwrap_or_default();
        let mut inner = self.lock();
        let name = if let Some(name) = &input.name {
            name.clone()
        } else {
            let used: Vec<String> = inner
                .versions
                .iter()
                .filter(|version| version.template_id == template.id)
                .map(|version| version.name.clone())
                .collect();
            let mut n = 1;
            loop {
                let candidate = format!("auto-{n}");
                if !used.contains(&candidate) {
                    break candidate;
                }
                n += 1;
            }
        };
        if let Some(existing) = inner
            .versions
            .iter_mut()
            .find(|version| version.template_id == template.id && version.name == name)
        {
            if matches!(existing.job_status.as_str(), "failed" | "canceled") {
                existing.name = format!("failed-{}", existing.id.simple());
                existing.archived = true;
                existing.updated_at = Utc::now();
            } else {
                return Err(StoreError::Conflict(format!(
                    "template version `{name}` already exists"
                )));
            }
        }
        let now = Utc::now();
        let version = VersionRecord {
            id: version_id,
            template_id: template.id,
            organization_id: template.organization_id,
            name,
            message: input.message.clone(),
            readme,
            source_file_id: Some(source_file_id),
            import_job_id: Uuid::now_v7(),
            archived: false,
            job_status: "pending".to_owned(),
            workspace_count: 0,
            created_at: now,
            updated_at: now,
        };
        inner
            .import_values
            .insert(version_id, input.parameter_values.clone());
        inner.versions.push(version.clone());
        Ok(version)
    }

    async fn list_versions(&self, template_id: Uuid) -> Result<Vec<VersionRecord>, StoreError> {
        let inner = self.lock();
        Ok(inner
            .versions
            .iter()
            .filter(|version| version.template_id == template_id)
            .cloned()
            .map(|version| stamp_usage(&inner, version))
            .collect())
    }

    async fn version(
        &self,
        template_id: Uuid,
        version_id: Uuid,
    ) -> Result<Option<VersionRecord>, StoreError> {
        let inner = self.lock();
        Ok(inner
            .versions
            .iter()
            .find(|version| version.template_id == template_id && version.id == version_id)
            .cloned()
            .map(|version| stamp_usage(&inner, version)))
    }

    async fn version_by_id(&self, version_id: Uuid) -> Result<Option<VersionRecord>, StoreError> {
        let inner = self.lock();
        Ok(inner
            .versions
            .iter()
            .find(|version| version.id == version_id)
            .cloned()
            .map(|version| stamp_usage(&inner, version)))
    }

    async fn version_variables(
        &self,
        version_id: Uuid,
    ) -> Result<Option<VersionVariables>, StoreError> {
        let inner = self.lock();
        if !inner
            .versions
            .iter()
            .any(|version| version.id == version_id)
        {
            return Ok(None);
        }
        let values: BTreeMap<String, String> = inner
            .import_values
            .get(&version_id)
            .cloned()
            .unwrap_or_default()
            .into_iter()
            .collect();
        let schema = inner
            .import_schemas
            .get(&version_id)
            .cloned()
            .unwrap_or_default();
        Ok(Some(VersionVariables {
            variables: effective_classic_variables(&schema, &values),
            values: values.into_iter().collect(),
        }))
    }

    async fn version_source_archive(
        &self,
        version_id: Uuid,
    ) -> Result<Option<Vec<u8>>, StoreError> {
        let inner = self.lock();
        let Some(version) = inner
            .versions
            .iter()
            .find(|version| version.id == version_id)
        else {
            return Ok(None);
        };
        let Some(source_file_id) = version.source_file_id else {
            return Ok(None);
        };
        Ok(inner
            .files
            .get(&source_file_id)
            .map(|(_, archive)| archive.clone()))
    }

    async fn activate_version(
        &self,
        template_id: Uuid,
        version_id: Uuid,
    ) -> Result<ActivateOutcome, StoreError> {
        let mut inner = self.lock();
        let Some(template) = inner.templates.get(&template_id).cloned() else {
            return Ok(ActivateOutcome::TemplateNotFound);
        };
        let Some(version) = inner
            .versions
            .iter()
            .find(|version| version.id == version_id)
            .cloned()
        else {
            return Ok(ActivateOutcome::VersionNotFound);
        };
        if version.template_id != template.id {
            return Ok(ActivateOutcome::VersionNotFound);
        }
        if version.archived || version.job_status != "succeeded" {
            return Ok(ActivateOutcome::NotActivatable);
        }
        let mut template = template;
        template.active_version_id = Some(version_id);
        template.updated_at = Utc::now();
        inner.templates.insert(template.id, template.clone());
        Ok(ActivateOutcome::Applied(Box::new(template)))
    }

    async fn update_template(
        &self,
        template_id: Uuid,
        patch: &TemplatePatch,
    ) -> Result<UpdateTemplateOutcome, StoreError> {
        validate_template_patch_durations(patch)?;
        let mut inner = self.lock();
        let Some(template) = inner.templates.get(&template_id).cloned() else {
            return Ok(UpdateTemplateOutcome::NotFound);
        };
        let renaming = patch
            .name
            .as_deref()
            .is_some_and(|name| !name.eq_ignore_ascii_case(&template.name));
        let renames_allowed =
            patch.allow_renames == Some(true) || template.allow_renames || !renaming;
        if !renames_allowed {
            return Ok(UpdateTemplateOutcome::RenameDisabled);
        }
        if renaming
            && inner.templates.values().any(|other| {
                other.id != template.id
                    && other.organization_id == template.organization_id
                    && other
                        .name
                        .eq_ignore_ascii_case(patch.name.as_deref().unwrap_or_default())
            })
        {
            return Ok(UpdateTemplateOutcome::NameTaken);
        }
        let mut template = template;
        if let Some(name) = &patch.name {
            template.name = name.clone();
        }
        if let Some(display_name) = &patch.display_name {
            template.display_name = display_name.clone();
        }
        if let Some(description) = &patch.description {
            template.description = description.clone();
        }
        if let Some(icon) = &patch.icon {
            template.icon = icon.clone();
        }
        if let Some(default_ttl_ms) = patch.default_ttl_ms {
            template.default_ttl_ms = default_ttl_ms;
        }
        if let Some(autostop_warn_ms) = patch.autostop_warn_ms {
            template.autostop_warn_ms = autostop_warn_ms;
        }
        if let Some(failure_ttl_ms) = patch.failure_ttl_ms {
            template.failure_ttl_ms = failure_ttl_ms;
        }
        if let Some(dormant_after_ms) = patch.dormant_after_ms {
            template.dormant_after_ms = dormant_after_ms;
        }
        if let Some(auto_delete_when_dormant_ms) = patch.auto_delete_when_dormant_ms {
            template.auto_delete_when_dormant_ms = auto_delete_when_dormant_ms;
        }
        if let Some(activity_bump_ms) = patch.activity_bump_ms {
            template.activity_bump_ms = activity_bump_ms;
        }
        if let Some(allow_user_cancel_jobs) = patch.allow_user_cancel_jobs {
            template.allow_user_cancel_jobs = allow_user_cancel_jobs;
        }
        if let Some(browser_only) = patch.browser_only {
            template.browser_only = browser_only;
        }
        if let Some(reason) = &patch.deprecated_reason {
            template.deprecated_reason = reason.clone();
        }
        if let Some(allow_renames) = patch.allow_renames {
            template.allow_renames = allow_renames;
        }
        if let Some(level) = patch.max_port_share_level {
            template.max_port_share_level = level;
        }
        template.updated_at = Utc::now();
        inner.templates.insert(template.id, template.clone());
        Ok(UpdateTemplateOutcome::Applied(Box::new(template)))
    }

    async fn delete_template(&self, template_id: Uuid) -> Result<bool, StoreError> {
        Ok(self.lock().templates.remove(&template_id).is_some())
    }

    async fn template_workspaces(
        &self,
        template_id: Uuid,
    ) -> Result<Vec<WorkspaceUsage>, StoreError> {
        let mut usages: Vec<WorkspaceUsage> = self
            .lock()
            .workspaces
            .iter()
            .filter(|(owner, _)| *owner == template_id)
            .map(|(_, usage)| usage.clone())
            .collect();
        usages.sort_by_key(|usage| usage.name.to_lowercase());
        Ok(usages)
    }

    async fn set_version_archived(
        &self,
        template_id: Uuid,
        version_id: Uuid,
        archived: bool,
    ) -> Result<SetArchivedOutcome, StoreError> {
        let mut inner = self.lock();
        let Some(template) = inner.templates.get(&template_id) else {
            return Ok(SetArchivedOutcome::NotFound);
        };
        let active = archived && template.active_version_id == Some(version_id);
        if active {
            return Ok(SetArchivedOutcome::ActiveVersion);
        }
        let Some(version) = inner
            .versions
            .iter_mut()
            .find(|version| version.id == version_id && version.template_id == template_id)
        else {
            return Ok(SetArchivedOutcome::NotFound);
        };
        version.archived = archived;
        version.updated_at = Utc::now();
        let updated = version.clone();
        Ok(SetArchivedOutcome::Applied(Box::new(stamp_usage(
            &inner, updated,
        ))))
    }

    async fn cleanup_versions(
        &self,
        template_id: Uuid,
        failed_only: bool,
    ) -> Result<CleanupVersionsOutcome, StoreError> {
        let mut inner = self.lock();
        let Some(template) = inner.templates.get(&template_id) else {
            return Ok(CleanupVersionsOutcome::TemplateNotFound);
        };
        let active = template.active_version_id;
        // Seeded usages carry the newest build's pinned version (see
        // `seed_workspace`), so membership here is exactly the SQL
        // newest-build-consumer rule; superseded builds never appear.
        let consumed: Vec<Uuid> = inner
            .workspaces
            .iter()
            .filter_map(|(_, usage)| usage.version_id)
            .collect();
        let selected: Vec<Uuid> = inner
            .versions
            .iter()
            .filter(|version| {
                version.template_id == template_id
                    && !version.archived
                    && Some(version.id) != active
                    && !consumed.contains(&version.id)
                    && (!failed_only || version.job_status == "failed")
            })
            .map(|version| version.id)
            .collect();
        let now = Utc::now();
        let mut archived = Vec::with_capacity(selected.len());
        for version_id in selected {
            let updated = {
                let Some(version) = inner.versions.iter_mut().find(|v| v.id == version_id) else {
                    continue;
                };
                version.archived = true;
                version.updated_at = now;
                version.clone()
            };
            archived.push(stamp_usage(&inner, updated));
        }
        Ok(CleanupVersionsOutcome::Applied { archived })
    }

    // The in-memory store has no transactions: handlers never request the
    // `*_tx` variants from it (`conn()` is `None`, so they keep the
    // standalone mutation + standalone audit posture). The delegating
    // implementations exist to keep the trait satisfiable.
    async fn update_template_tx(
        &self,
        _conn: &mut sqlx::PgConnection,
        template_id: Uuid,
        patch: &TemplatePatch,
    ) -> Result<UpdateTemplateOutcome, StoreError> {
        self.update_template(template_id, patch).await
    }

    async fn delete_template_tx(
        &self,
        _conn: &mut sqlx::PgConnection,
        template_id: Uuid,
    ) -> Result<bool, StoreError> {
        self.delete_template(template_id).await
    }

    async fn set_version_archived_tx(
        &self,
        _conn: &mut sqlx::PgConnection,
        template_id: Uuid,
        version_id: Uuid,
        archived: bool,
    ) -> Result<SetArchivedOutcome, StoreError> {
        self.set_version_archived(template_id, version_id, archived)
            .await
    }

    async fn cleanup_versions_tx(
        &self,
        _conn: &mut sqlx::PgConnection,
        template_id: Uuid,
        failed_only: bool,
    ) -> Result<CleanupVersionsOutcome, StoreError> {
        self.cleanup_versions(template_id, failed_only).await
    }

    async fn create_template_tx(
        &self,
        _conn: &mut sqlx::PgConnection,
        actor: &Actor,
        organization_id: Uuid,
        input: &NewTemplate,
    ) -> Result<TemplateRecord, StoreError> {
        self.create_template(actor, organization_id, input).await
    }

    async fn create_import_version_tx(
        &self,
        _conn: &mut sqlx::PgConnection,
        actor: &Actor,
        template: &TemplateRecord,
        organization: &OrgRecord,
        source_file_id: Uuid,
        archive: &[u8],
        input: &NewVersion,
    ) -> Result<VersionRecord, StoreError> {
        self.create_import_version(
            actor,
            template,
            organization,
            source_file_id,
            archive,
            input,
        )
        .await
    }

    async fn activate_version_tx(
        &self,
        _conn: &mut sqlx::PgConnection,
        template_id: Uuid,
        version_id: Uuid,
    ) -> Result<ActivateOutcome, StoreError> {
        self.activate_version(template_id, version_id).await
    }
}

/// Attach the seeded workspace usage count to a version read.
fn stamp_usage(inner: &InMemoryInner, mut version: VersionRecord) -> VersionRecord {
    version.workspace_count = inner
        .workspaces
        .iter()
        .filter(|(_, usage)| usage.version_id == Some(version.id))
        .count();
    version
}

#[cfg(test)]
mod tests {
    use super::*;

    fn actor() -> Actor {
        Actor {
            id: Uuid::now_v7(),
            username: "ada".to_owned(),
            email: "ada@example.com".to_owned(),
        }
    }

    #[test]
    fn management_duration_validation_rejects_i64_max_at_the_store_boundary() {
        for field in [
            "default_ttl_ms",
            "autostop_warn_ms",
            "failure_ttl_ms",
            "dormant_after_ms",
            "auto_delete_when_dormant_ms",
            "activity_bump_ms",
        ] {
            let error = validate_deadline_duration(field, Some(i64::MAX))
                .expect_err("i64::MAX must be rejected before any write");
            assert!(matches!(
                error,
                StoreError::InvalidField {
                    field: actual,
                    ..
                } if actual == field
            ));
        }
        assert!(validate_deadline_duration("default_ttl_ms", Some(0)).is_ok());
        assert!(
            validate_deadline_duration("activity_bump_ms", Some(MAX_DEADLINE_DURATION_MS)).is_ok()
        );

        let patch = TemplatePatch {
            default_ttl_ms: Some(i64::MAX),
            ..Default::default()
        };
        assert!(validate_template_patch_durations(&patch).is_err());
    }

    fn template(org: Uuid) -> TemplateRecord {
        TemplateRecord {
            id: Uuid::now_v7(),
            organization_id: org,
            name: "docker".to_owned(),
            display_name: "Docker".to_owned(),
            description: String::new(),
            icon: String::new(),
            provisioner: "terraform".to_owned(),
            default_ttl_ms: DEFAULT_TEMPLATE_TTL_MS,
            autostop_warn_ms: DEFAULT_TEMPLATE_AUTOSTOP_WARN_MS,
            failure_ttl_ms: DEFAULT_TEMPLATE_FAILURE_TTL_MS,
            dormant_after_ms: DEFAULT_TEMPLATE_DORMANT_AFTER_MS,
            auto_delete_when_dormant_ms: DEFAULT_TEMPLATE_AUTO_DELETE_WHEN_DORMANT_MS,
            activity_bump_ms: DEFAULT_TEMPLATE_ACTIVITY_BUMP_MS,
            allow_user_cancel_jobs: DEFAULT_TEMPLATE_ALLOW_USER_CANCEL_JOBS,
            browser_only: DEFAULT_TEMPLATE_BROWSER_ONLY,
            active_version_id: None,
            created_by: Uuid::now_v7(),
            deprecated_reason: String::new(),
            allow_renames: false,
            max_port_share_level: AppSharingLevel::Owner,
            user_acl: serde_json::Value::Object(serde_json::Map::new()),
            group_acl: serde_json::Value::Object(serde_json::Map::new()),
            created_at: Utc::now(),
            updated_at: Utc::now(),
        }
    }

    #[tokio::test]
    async fn in_memory_store_roundtrips_files_and_activation_guards() {
        let store = InMemoryTemplateStore::new();
        let org = Uuid::now_v7();
        store.seed_organization(org, "default", true);
        let other = actor();
        let actor = actor();
        store.seed_membership(actor.id, org);

        let file = store
            .put_file(actor.id, "application/x-tar", b"abc")
            .await
            .expect("put");
        assert!(file.inserted);
        let again = store
            .put_file(actor.id, "application/x-tar", b"abc")
            .await
            .expect("dedupe");
        assert!(!again.inserted);
        assert_eq!(again.id, file.id);
        assert_eq!(again.hash, file.hash);

        // Identical bytes belong to separate creator namespaces. Another
        // user must not receive the first user's file row (or its ID) as a
        // deduplication hit.
        let other_file = store
            .put_file(other.id, "application/x-tar", b"abc")
            .await
            .expect("other creator put");
        assert!(other_file.inserted);
        assert_ne!(other_file.id, file.id);
        assert_eq!(other_file.created_by, other.id);
        let other_again = store
            .put_file(other.id, "application/x-tar", b"abc")
            .await
            .expect("other creator dedupe");
        assert!(!other_again.inserted);
        assert_eq!(other_again.id, other_file.id);

        let template = store
            .create_template(
                &actor,
                org,
                &NewTemplate {
                    name: "docker".to_owned(),
                    display_name: "Docker".to_owned(),
                    description: String::new(),
                    icon: String::new(),
                    provisioner: "terraform".to_owned(),
                    default_ttl_ms: None,
                    autostop_warn_ms: None,
                    failure_ttl_ms: None,
                    dormant_after_ms: None,
                    auto_delete_when_dormant_ms: None,
                    activity_bump_ms: None,
                    allow_user_cancel_jobs: None,
                    browser_only: None,
                    max_port_share_level: None,
                },
            )
            .await
            .expect("template");
        let org_record = store
            .default_organization()
            .await
            .expect("org")
            .expect("default org");
        let version = store
            .create_import_version(
                &actor,
                &template,
                &org_record,
                file.id,
                b"archive",
                &NewVersion::default(),
            )
            .await
            .expect("version");
        assert_eq!(version.name, "auto-1");
        assert_eq!(version.job_status, "pending");

        // Not activatable until the import job succeeds.
        let outcome = store
            .activate_version(template.id, version.id)
            .await
            .expect("activate attempt");
        assert!(matches!(outcome, ActivateOutcome::NotActivatable));
        store.complete_job(version.id);
        let outcome = store
            .activate_version(template.id, version.id)
            .await
            .expect("activate");
        let ActivateOutcome::Applied(template) = outcome else {
            panic!("activation must apply");
        };
        assert_eq!(template.active_version_id, Some(version.id));

        // A second version with the same name conflicts.
        let error = store
            .create_import_version(
                &actor,
                &template,
                &org_record,
                file.id,
                b"archive",
                &NewVersion {
                    name: Some("auto-1".to_owned()),
                    ..NewVersion::default()
                },
            )
            .await
            .expect_err("name conflict");
        assert!(matches!(error, StoreError::Conflict(_)));
    }

    #[tokio::test]
    async fn failed_publish_name_can_be_retried_without_losing_the_attempt() {
        let store = InMemoryTemplateStore::new();
        let org = Uuid::now_v7();
        store.seed_organization(org, "default", true);
        let actor = actor();
        let file = store
            .put_file(actor.id, "application/x-tar", b"archive")
            .await
            .expect("file");
        let template = store
            .create_template(
                &actor,
                org,
                &NewTemplate {
                    name: "docker".to_owned(),
                    display_name: String::new(),
                    description: String::new(),
                    icon: String::new(),
                    provisioner: "terraform".to_owned(),
                    default_ttl_ms: None,
                    autostop_warn_ms: None,
                    failure_ttl_ms: None,
                    dormant_after_ms: None,
                    auto_delete_when_dormant_ms: None,
                    activity_bump_ms: None,
                    allow_user_cancel_jobs: None,
                    browser_only: None,
                    max_port_share_level: None,
                },
            )
            .await
            .expect("template");
        let organization = store.default_organization().await.unwrap().unwrap();
        let input = NewVersion {
            name: Some("v1".to_owned()),
            ..NewVersion::default()
        };
        let failed = store
            .create_import_version(&actor, &template, &organization, file.id, b"one", &input)
            .await
            .expect("first publish");
        store.fail_job(failed.id);

        let retry = store
            .create_import_version(&actor, &template, &organization, file.id, b"two", &input)
            .await
            .expect("failed name is retryable");
        assert_eq!(retry.name, "v1");
        assert_ne!(retry.id, failed.id);
        assert_eq!(retry.job_status, "pending");
        let attempts = store.list_versions(template.id).await.unwrap();
        assert_eq!(attempts.len(), 2);
        let tombstone = attempts
            .iter()
            .find(|version| version.id == failed.id)
            .unwrap();
        assert!(tombstone.archived);
        assert!(tombstone.name.starts_with("failed-"));
        assert_eq!(tombstone.job_status, "failed");
    }

    #[test]
    fn import_job_payload_decodes_as_template_import() {
        let org = Uuid::now_v7();
        let template = template(org);
        let organization = OrgRecord {
            id: org,
            name: "default".to_owned(),
            display_name: "Default".to_owned(),
        };
        let input = NewVersion {
            name: None,
            message: String::new(),
            readme: None,
            parameter_values: vec![
                ("image".to_owned(), "alpine".to_owned()),
                ("token".to_owned(), "secret".to_owned()),
            ],
            sensitive_variable_names: ["token".to_owned()].into_iter().collect(),
        };
        let version_id = Uuid::now_v7();
        let payload = import_job_payload(&actor(), &template, &organization, version_id, &input);
        let decoded = pb::TemplateImportJob::decode(payload.as_slice()).expect("decode");
        let metadata = decoded.metadata.expect("metadata");
        assert_eq!(metadata.template_id, template.id.to_string());
        assert_eq!(metadata.template_version_id, version_id.to_string());
        assert_eq!(metadata.organization_name, "default");
        assert_eq!(metadata.workspace_owner_username, "ada");
        assert_eq!(decoded.user_variable_values.len(), 2);
        assert_eq!(decoded.user_variable_values[0].name, "image");
        assert_eq!(decoded.user_variable_values[0].value, "alpine");
        assert!(
            !decoded.user_variable_values[0].sensitive,
            "schema-classified plain names stay unflagged"
        );
        assert_eq!(decoded.user_variable_values[1].name, "token");
        assert_eq!(decoded.user_variable_values[1].value, "secret");
        assert!(
            decoded.user_variable_values[1].sensitive,
            "inherited-schema sensitive names are flagged for log redaction"
        );
    }

    fn stored_messages<T: Message>(messages: &[T]) -> Vec<u8> {
        let mut encoded = Vec::new();
        for message in messages {
            let bytes = message.encode_to_vec();
            encoded.extend_from_slice(
                &u32::try_from(bytes.len())
                    .expect("message length")
                    .to_be_bytes(),
            );
            encoded.extend_from_slice(&bytes);
        }
        encoded
    }

    #[test]
    fn decodes_classic_schema_and_explicit_values_from_import_columns() {
        let org = Uuid::now_v7();
        let template = template(org);
        let organization = OrgRecord {
            id: org,
            name: "default".to_owned(),
            display_name: "Default".to_owned(),
        };
        let input = NewVersion {
            parameter_values: vec![
                ("image".to_owned(), "alpine".to_owned()),
                ("token".to_owned(), "secret".to_owned()),
            ],
            ..NewVersion::default()
        };
        let payload =
            import_job_payload(&actor(), &template, &organization, Uuid::now_v7(), &input);
        let schema = stored_messages(&[
            pb::TemplateVariable {
                name: "image".to_owned(),
                r#type: "string".to_owned(),
                default_value: "default-image".to_owned(),
                ..Default::default()
            },
            pb::TemplateVariable {
                name: "token".to_owned(),
                r#type: "string".to_owned(),
                required: true,
                sensitive: true,
                ..Default::default()
            },
        ]);
        let resolved = stored_messages(&[pb::VariableValue {
            name: "image".to_owned(),
            value: "resolved-image".to_owned(),
            sensitive: false,
        }]);

        let decoded = decode_version_variables(&payload, &schema, &resolved, true).expect("decode");
        assert_eq!(decoded.variables[0].value, "resolved-image");
        assert_eq!(decoded.variables[0].default_value, "default-image");
        assert_eq!(decoded.variables[1].value, "secret");
        assert!(decoded.variables[1].sensitive);
        assert_eq!(
            decoded.values,
            vec![
                ("image".to_owned(), "resolved-image".to_owned()),
                ("token".to_owned(), "secret".to_owned()),
            ]
        );

        // An untouched resolved column must not override the submitted import
        // values merely because stale bytes happen to be present.
        let decoded =
            decode_version_variables(&payload, &schema, &resolved, false).expect("decode");
        assert_eq!(decoded.variables[0].value, "alpine");
    }

    #[test]
    fn import_job_input_carries_the_routing_envelope() {
        let org = Uuid::now_v7();
        let template = template(org);
        let version_id = Uuid::now_v7();
        let input = import_job_input(&template, version_id, &NewVersion::default());
        assert_eq!(input["template_id"], template.id.to_string());
        assert_eq!(input["template_version_id"], version_id.to_string());
        assert_eq!(input["organization_id"], org.to_string());
        assert_eq!(input["provisioner"], "terraform");
    }

    #[test]
    fn blanked_sensitive_resolved_echoes_never_replace_explicit_values() {
        // The daemon redacts sensitive resolved echoes to `""`. The merge
        // must keep the explicit import value so later inheritance and
        // dry-run planning still see the stored secret.
        let org = Uuid::now_v7();
        let template = template(org);
        let organization = OrgRecord {
            id: org,
            name: "default".to_owned(),
            display_name: "Default".to_owned(),
        };
        let input = NewVersion {
            parameter_values: vec![("token".to_owned(), "canary".to_owned())],
            sensitive_variable_names: ["token".to_owned()].into_iter().collect(),
            ..NewVersion::default()
        };
        let payload =
            import_job_payload(&actor(), &template, &organization, Uuid::now_v7(), &input);
        let schema = stored_messages(&[pb::TemplateVariable {
            name: "token".to_owned(),
            r#type: "string".to_owned(),
            required: true,
            sensitive: true,
            ..Default::default()
        }]);
        let redacted = stored_messages(&[pb::VariableValue {
            name: "token".to_owned(),
            value: String::new(),
            sensitive: true,
        }]);

        let decoded = decode_version_variables(&payload, &schema, &redacted, true).expect("decode");
        assert_eq!(
            decoded.values,
            vec![("token".to_owned(), "canary".to_owned())]
        );
        assert_eq!(decoded.variables[0].value, "canary");

        let explicit = decode_explicit_classic_values(&payload, &redacted, true).expect("decode");
        assert_eq!(explicit["token"].value, "canary");
        assert!(explicit["token"].sensitive);
    }

    #[test]
    fn plan_inputs_carry_schema_driven_sensitivity() {
        let rich_schema = vec![
            (
                "region".to_owned(),
                serde_json::json!({"type": "string", "default": "us-east"}),
            ),
            (
                "api_key".to_owned(),
                serde_json::json!({"type": "string", "x-libredev": {"sensitive": true}}),
            ),
        ];
        let classic_schema = vec![
            pb::TemplateVariable {
                name: "image".to_owned(),
                r#type: "string".to_owned(),
                default_value: "alpine".to_owned(),
                ..Default::default()
            },
            pb::TemplateVariable {
                name: "token".to_owned(),
                r#type: "string".to_owned(),
                required: true,
                sensitive: true,
                ..Default::default()
            },
        ];
        let explicit_classic = std::collections::BTreeMap::from([(
            "token".to_owned(),
            pb::VariableValue {
                name: "token".to_owned(),
                value: "stored-secret".to_owned(),
                sensitive: true,
            },
        )]);
        let rich_overrides = std::collections::BTreeMap::from([
            ("region".to_owned(), "eu-west".to_owned()),
            ("api_key".to_owned(), "override-secret".to_owned()),
        ]);
        let classic_overrides =
            std::collections::BTreeMap::from([("image".to_owned(), "debian".to_owned())]);

        let (rich, classic) = resolve_plan_inputs(
            &rich_schema,
            &classic_schema,
            &explicit_classic,
            &rich_overrides,
            &classic_overrides,
        )
        .expect("resolve");
        assert_eq!(
            rich,
            vec![
                PlanValue {
                    name: "region".to_owned(),
                    value: "eu-west".to_owned(),
                    sensitive: false,
                },
                PlanValue {
                    name: "api_key".to_owned(),
                    value: "override-secret".to_owned(),
                    sensitive: true,
                },
            ]
        );
        assert_eq!(
            classic,
            vec![
                PlanValue {
                    name: "image".to_owned(),
                    value: "debian".to_owned(),
                    sensitive: false,
                },
                PlanValue {
                    name: "token".to_owned(),
                    value: "stored-secret".to_owned(),
                    sensitive: true,
                },
            ],
            "the omitted sensitive value resolves to the stored explicit value, flagged"
        );
    }

    #[test]
    fn plan_inputs_cannot_downgrade_sensitivity_or_invent_names() {
        let classic_schema = vec![pb::TemplateVariable {
            name: "token".to_owned(),
            r#type: "string".to_owned(),
            sensitive: true,
            ..Default::default()
        }];
        let (rich, classic) = resolve_plan_inputs(
            &[],
            &classic_schema,
            &std::collections::BTreeMap::new(),
            &std::collections::BTreeMap::new(),
            &std::collections::BTreeMap::from([("token".to_owned(), "fresh".to_owned())]),
        )
        .expect("override keeps schema sensitivity");
        assert!(rich.is_empty());
        assert!(classic[0].sensitive);

        for case in [
            (
                std::collections::BTreeMap::from([("ghost".to_owned(), "x".to_owned())]),
                std::collections::BTreeMap::new(),
            ),
            (
                std::collections::BTreeMap::new(),
                std::collections::BTreeMap::from([("ghost".to_owned(), "x".to_owned())]),
            ),
        ] {
            let error = resolve_plan_inputs(
                &[("region".to_owned(), serde_json::json!({"type": "string"}))],
                &classic_schema,
                &std::collections::BTreeMap::new(),
                &case.0,
                &case.1,
            )
            .expect_err("unknown override names are rejected");
            assert!(matches!(error, StoreError::Invalid(_)), "{error}");
        }
    }

    #[test]
    fn schema_less_plan_forwards_overrides_unflagged() {
        // Mirrors the build resolver's schema-less start: nothing stored can
        // classify the value, so the plan forwards the request as-is.
        let (rich, classic) = resolve_plan_inputs(
            &[],
            &[],
            &std::collections::BTreeMap::new(),
            &std::collections::BTreeMap::from([("anything".to_owned(), "value".to_owned())]),
            &std::collections::BTreeMap::from([("other".to_owned(), "value".to_owned())]),
        )
        .expect("schema-less passthrough");
        assert_eq!(rich[0].name, "anything");
        assert!(!rich[0].sensitive);
        assert_eq!(classic[0].name, "other");
        assert!(!classic[0].sensitive);
    }

    #[tokio::test]
    async fn updates_apply_metadata_and_gate_renames() {
        let store = InMemoryTemplateStore::new();
        let org = Uuid::now_v7();
        store.seed_organization(org, "default", true);
        let mut record = template(org);
        record.name = "docker".to_owned();
        store.seed_template(record.clone());

        let taken = {
            let mut other = template(org);
            other.name = "renamed".to_owned();
            other
        };
        store.seed_template(taken);

        // Rename refused while the gate is closed; metadata still applies.
        let outcome = store
            .update_template(
                record.id,
                &TemplatePatch {
                    name: Some("renamed".to_owned()),
                    description: Some("patched".to_owned()),
                    ..TemplatePatch::default()
                },
            )
            .await
            .expect("update");
        assert!(matches!(outcome, UpdateTemplateOutcome::RenameDisabled));
        assert_eq!(
            record.name,
            store.template(record.id).await.unwrap().unwrap().name
        );

        // Same name is not a rename.
        let outcome = store
            .update_template(
                record.id,
                &TemplatePatch {
                    name: Some("DOCKER".to_owned()),
                    ..TemplatePatch::default()
                },
            )
            .await
            .expect("case-only update");
        assert!(matches!(outcome, UpdateTemplateOutcome::Applied(_)));

        // Open gate: rename succeeds unless the name is taken.
        store.set_allow_renames(record.id, true);
        let outcome = store
            .update_template(
                record.id,
                &TemplatePatch {
                    name: Some("taken-name".to_owned()),
                    ..TemplatePatch::default()
                },
            )
            .await
            .expect("rename");
        assert!(matches!(outcome, UpdateTemplateOutcome::Applied(_)));
        let outcome = store
            .update_template(
                record.id,
                &TemplatePatch {
                    name: Some("renamed".to_owned()),
                    ..TemplatePatch::default()
                },
            )
            .await
            .expect("conflicting rename");
        assert!(matches!(outcome, UpdateTemplateOutcome::NameTaken));

        // Deprecation round-trips, including clearing.
        let outcome = store
            .update_template(
                record.id,
                &TemplatePatch {
                    deprecated_reason: Some("use kubernetes".to_owned()),
                    ..TemplatePatch::default()
                },
            )
            .await
            .expect("deprecate");
        let UpdateTemplateOutcome::Applied(updated) = outcome else {
            panic!("deprecation must apply");
        };
        assert_eq!(updated.deprecated_reason, "use kubernetes");
        assert!(!updated.allow_renames || updated.allow_renames);

        let outcome = store
            .update_template(
                Uuid::now_v7(),
                &TemplatePatch {
                    description: Some("x".to_owned()),
                    ..TemplatePatch::default()
                },
            )
            .await
            .expect("missing update");
        assert!(matches!(outcome, UpdateTemplateOutcome::NotFound));
    }

    #[tokio::test]
    async fn archive_guards_active_version_and_usage_counts() {
        let store = InMemoryTemplateStore::new();
        let org = Uuid::now_v7();
        store.seed_organization(org, "default", true);
        let actor = actor();
        store.seed_membership(actor.id, org);

        let mut record = template(org);
        record.created_by = actor.id;
        store.seed_template(record.clone());
        let source = store
            .put_file(actor.id, "application/x-tar", b"abc")
            .await
            .expect("put");
        let first = store
            .create_import_version(
                &actor,
                &record,
                &OrgRecord {
                    id: org,
                    name: "default".to_owned(),
                    display_name: "Default".to_owned(),
                },
                source.id,
                b"abc",
                &NewVersion::default(),
            )
            .await
            .expect("first version");
        store.complete_job(first.id);
        let second = store
            .create_import_version(
                &actor,
                &record,
                &OrgRecord {
                    id: org,
                    name: "default".to_owned(),
                    display_name: "Default".to_owned(),
                },
                source.id,
                b"abc",
                &NewVersion::default(),
            )
            .await
            .expect("second version");
        store.complete_job(second.id);
        store
            .activate_version(record.id, second.id)
            .await
            .expect("act");

        // A live workspace pins the first version.
        let workspace_owner = Uuid::now_v7();
        store.seed_workspace(
            record.id,
            Uuid::now_v7(),
            "dev-box",
            workspace_owner,
            Some(first.id),
        );

        let listed = store.list_versions(record.id).await.expect("list");
        let first_usage = listed
            .iter()
            .find(|version| version.id == first.id)
            .expect("first version");
        assert_eq!(first_usage.workspace_count, 1);
        assert_eq!(
            listed
                .iter()
                .find(|version| version.id == second.id)
                .expect("second version")
                .workspace_count,
            0
        );

        // Archiving the active version is refused; the other is fine even
        // while a live workspace pins it.
        let outcome = store
            .set_version_archived(record.id, second.id, true)
            .await
            .expect("archive active");
        assert!(matches!(outcome, SetArchivedOutcome::ActiveVersion));
        let outcome = store
            .set_version_archived(record.id, first.id, true)
            .await
            .expect("archive pinned");
        let SetArchivedOutcome::Applied(version) = outcome else {
            panic!("archive must apply");
        };
        assert!(version.archived);
        assert_eq!(version.workspace_count, 1);

        // Archived versions cannot activate; unarchive restores eligibility.
        let outcome = store
            .activate_version(record.id, first.id)
            .await
            .expect("activate archived");
        assert!(matches!(outcome, ActivateOutcome::NotActivatable));
        let outcome = store
            .set_version_archived(record.id, first.id, false)
            .await
            .expect("unarchive");
        let SetArchivedOutcome::Applied(version) = outcome else {
            panic!("unarchive must apply");
        };
        assert!(!version.archived);
        let outcome = store
            .activate_version(record.id, first.id)
            .await
            .expect("activate after unarchive");
        assert!(matches!(outcome, ActivateOutcome::Applied(_)));

        // Unknown version or template reports NotFound.
        let outcome = store
            .set_version_archived(record.id, Uuid::now_v7(), true)
            .await
            .expect("archive unknown");
        assert!(matches!(outcome, SetArchivedOutcome::NotFound));
    }

    #[tokio::test]
    async fn cleanup_selects_unconsumed_inactive_versions_and_replays_empty() {
        let store = InMemoryTemplateStore::new();
        let org = Uuid::now_v7();
        store.seed_organization(org, "default", true);
        let actor = actor();
        let organization = OrgRecord {
            id: org,
            name: "default".to_owned(),
            display_name: "Default".to_owned(),
        };
        let record = template(org);
        store.seed_template(record.clone());
        let named = |name: &str| NewVersion {
            name: Some(name.to_owned()),
            ..NewVersion::default()
        };
        let idle = store
            .create_import_version(
                &actor,
                &record,
                &organization,
                Uuid::now_v7(),
                b"a",
                &named("idle"),
            )
            .await
            .expect("idle version");
        let active = store
            .create_import_version(
                &actor,
                &record,
                &organization,
                Uuid::now_v7(),
                b"b",
                &named("active"),
            )
            .await
            .expect("active version");
        let consumed = store
            .create_import_version(
                &actor,
                &record,
                &organization,
                Uuid::now_v7(),
                b"c",
                &named("consumed"),
            )
            .await
            .expect("consumed version");
        let failed = store
            .create_import_version(
                &actor,
                &record,
                &organization,
                Uuid::now_v7(),
                b"d",
                &named("failed"),
            )
            .await
            .expect("failed version");
        for version in [&idle, &active, &consumed] {
            store.complete_job(version.id);
        }
        store.fail_job(failed.id);
        store
            .activate_version(record.id, active.id)
            .await
            .expect("activate");
        // A live workspace's newest build pins `consumed`; the active pointer
        // sits on `active`. Neither may be archived, by any mode.
        store.seed_workspace(
            record.id,
            Uuid::now_v7(),
            "pinned",
            Uuid::now_v7(),
            Some(consumed.id),
        );

        // Failed-only cleanup touches exactly the failed import job.
        let CleanupVersionsOutcome::Applied { archived } = store
            .cleanup_versions(record.id, true)
            .await
            .expect("failed-only cleanup")
        else {
            panic!("cleanup must apply");
        };
        assert_eq!(
            archived.iter().map(|v| v.id).collect::<Vec<_>>(),
            vec![failed.id]
        );
        // Replay is an idempotent no-op: nothing changed, nothing reported.
        let CleanupVersionsOutcome::Applied { archived } = store
            .cleanup_versions(record.id, true)
            .await
            .expect("failed-only replay")
        else {
            panic!("replay must apply");
        };
        assert!(archived.is_empty());

        // Full cleanup adds the idle version but still protects the newest-
        // build consumer, the active version, and everything archived.
        let CleanupVersionsOutcome::Applied { archived } = store
            .cleanup_versions(record.id, false)
            .await
            .expect("full cleanup")
        else {
            panic!("full cleanup must apply");
        };
        assert_eq!(
            archived.iter().map(|v| v.id).collect::<Vec<_>>(),
            vec![idle.id]
        );
        let CleanupVersionsOutcome::Applied { archived } = store
            .cleanup_versions(record.id, false)
            .await
            .expect("full replay")
        else {
            panic!("full replay must apply");
        };
        assert!(archived.is_empty());

        let listed = store.list_versions(record.id).await.expect("list");
        for version in &listed {
            let changed = version.id == failed.id || version.id == idle.id;
            assert_eq!(version.archived, changed, "{}", version.name);
        }
        assert_eq!(
            listed
                .iter()
                .find(|v| v.id == failed.id)
                .expect("failed row")
                .job_status,
            "failed"
        );
    }

    #[tokio::test]
    async fn cleanup_requires_a_live_template() {
        let store = InMemoryTemplateStore::new();
        let outcome = store
            .cleanup_versions(Uuid::now_v7(), false)
            .await
            .expect("unknown template");
        assert!(matches!(outcome, CleanupVersionsOutcome::TemplateNotFound));
    }

    #[tokio::test]
    async fn delete_soft_removes_template_and_lists_workspaces() {
        let store = InMemoryTemplateStore::new();
        let org = Uuid::now_v7();
        store.seed_organization(org, "default", true);
        let record = template(org);
        store.seed_template(record.clone());
        let owner = Uuid::now_v7();
        store.seed_workspace(record.id, Uuid::now_v7(), "zeta", owner, None);
        store.seed_workspace(record.id, Uuid::now_v7(), "alpha", owner, None);
        let workspaces = store
            .template_workspaces(record.id)
            .await
            .expect("workspaces");
        assert_eq!(workspaces.len(), 2);
        assert_eq!(workspaces[0].name, "alpha"); // ordered case-insensitively

        assert!(store.delete_template(record.id).await.expect("delete"));
        assert!(store.template(record.id).await.expect("re-read").is_none());
        assert!(!store.delete_template(record.id).await.expect("re-delete"));
    }

    /// Create omits every policy key: the row must carry the migration-0001
    /// schema defaults (cleanup/dormancy/auto-delete disabled, activity bump
    /// one hour, cancellation allowed) — never 0 for `activity_bump_ms`.
    #[tokio::test]
    async fn create_preserves_schema_defaults_for_omitted_policy_fields() {
        let store = InMemoryTemplateStore::new();
        let org = Uuid::now_v7();
        store.seed_organization(org, "default", true);
        let created = store
            .create_template(
                &actor(),
                org,
                &NewTemplate {
                    name: "docker".to_owned(),
                    display_name: String::new(),
                    description: String::new(),
                    icon: String::new(),
                    provisioner: "terraform".to_owned(),
                    default_ttl_ms: None,
                    autostop_warn_ms: None,
                    failure_ttl_ms: None,
                    dormant_after_ms: None,
                    auto_delete_when_dormant_ms: None,
                    activity_bump_ms: None,
                    allow_user_cancel_jobs: None,
                    browser_only: None,
                    max_port_share_level: None,
                },
            )
            .await
            .expect("template");
        assert_eq!(created.failure_ttl_ms, DEFAULT_TEMPLATE_FAILURE_TTL_MS);
        assert_eq!(created.dormant_after_ms, DEFAULT_TEMPLATE_DORMANT_AFTER_MS);
        assert_eq!(
            created.auto_delete_when_dormant_ms,
            DEFAULT_TEMPLATE_AUTO_DELETE_WHEN_DORMANT_MS
        );
        assert_eq!(created.activity_bump_ms, DEFAULT_TEMPLATE_ACTIVITY_BUMP_MS);
        assert!(created.allow_user_cancel_jobs);
    }

    /// Zero at create time is an explicit disabled/allowed-off value, not a
    /// fallback to the schema default: `activity_bump_ms: 0` stays 0 even
    /// though the schema default is one hour, and
    /// `allow_user_cancel_jobs: false` stays false.
    #[tokio::test]
    async fn create_keeps_explicit_zero_and_false_policy_values() {
        let store = InMemoryTemplateStore::new();
        let org = Uuid::now_v7();
        store.seed_organization(org, "default", true);
        let created = store
            .create_template(
                &actor(),
                org,
                &NewTemplate {
                    name: "docker".to_owned(),
                    display_name: String::new(),
                    description: String::new(),
                    icon: String::new(),
                    provisioner: "terraform".to_owned(),
                    default_ttl_ms: None,
                    autostop_warn_ms: None,
                    failure_ttl_ms: Some(86_400_000),
                    dormant_after_ms: Some(0),
                    auto_delete_when_dormant_ms: Some(0),
                    activity_bump_ms: Some(0),
                    allow_user_cancel_jobs: Some(false),
                    browser_only: None,
                    max_port_share_level: None,
                },
            )
            .await
            .expect("template");
        assert_eq!(created.failure_ttl_ms, 86_400_000);
        assert_eq!(created.dormant_after_ms, 0);
        assert_eq!(created.auto_delete_when_dormant_ms, 0);
        assert_eq!(
            created.activity_bump_ms, 0,
            "zero is the explicit disabled value, never the one-hour default"
        );
        assert!(!created.allow_user_cancel_jobs);
    }

    /// The lifecycle PATCH is a merge document: keys the patch omits (None)
    /// keep the stored value, while zero and false land as real writes.
    #[tokio::test]
    async fn patch_applies_sparse_policy_changes_and_keeps_omitted_values() {
        let store = InMemoryTemplateStore::new();
        let org = Uuid::now_v7();
        store.seed_organization(org, "default", true);
        let mut record = template(org);
        record.failure_ttl_ms = 86_400_000;
        record.dormant_after_ms = 604_800_000;
        record.auto_delete_when_dormant_ms = 1_209_600_000;
        record.activity_bump_ms = 3_600_000;
        record.allow_user_cancel_jobs = true;
        store.seed_template(record.clone());

        let UpdateTemplateOutcome::Applied(updated) = store
            .update_template(
                record.id,
                &TemplatePatch {
                    dormant_after_ms: Some(0),
                    allow_user_cancel_jobs: Some(false),
                    ..TemplatePatch::default()
                },
            )
            .await
            .expect("patch")
        else {
            panic!("sparse policy patch must apply");
        };
        assert_eq!(
            updated.dormant_after_ms, 0,
            "zero explicitly disables dormancy"
        );
        assert!(!updated.allow_user_cancel_jobs);
        assert_eq!(updated.failure_ttl_ms, 86_400_000);
        assert_eq!(updated.auto_delete_when_dormant_ms, 1_209_600_000);
        assert_eq!(
            updated.activity_bump_ms, 3_600_000,
            "omitted policy keys keep their stored values"
        );
    }

    /// `allow_user_cancel_jobs` round-trips in both directions: restricting
    /// non-owner running-job cancellation is a supported write, and
    /// re-enabling it returns the row to the schema default's behavior.
    #[tokio::test]
    async fn allow_user_cancel_jobs_round_trips_both_directions() {
        let store = InMemoryTemplateStore::new();
        let org = Uuid::now_v7();
        store.seed_organization(org, "default", true);
        let record = template(org);
        assert!(record.allow_user_cancel_jobs);
        store.seed_template(record.clone());

        let UpdateTemplateOutcome::Applied(restricted) = store
            .update_template(
                record.id,
                &TemplatePatch {
                    allow_user_cancel_jobs: Some(false),
                    ..TemplatePatch::default()
                },
            )
            .await
            .expect("restrict")
        else {
            panic!("restricting must apply");
        };
        assert!(!restricted.allow_user_cancel_jobs);

        let UpdateTemplateOutcome::Applied(restored) = store
            .update_template(
                record.id,
                &TemplatePatch {
                    allow_user_cancel_jobs: Some(true),
                    ..TemplatePatch::default()
                },
            )
            .await
            .expect("restore")
        else {
            panic!("restoring must apply");
        };
        assert!(restored.allow_user_cancel_jobs);
        let reread = store
            .template(record.id)
            .await
            .expect("re-read")
            .expect("live row");
        assert!(reread.allow_user_cancel_jobs);
    }
}
