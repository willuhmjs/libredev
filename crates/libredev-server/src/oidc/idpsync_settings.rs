//! Durable, versioned runtime IdP-sync settings.
//!
//! This module is deliberately storage-only. It does not mount routes or
//! add authorization resources/scopes; those surfaces belong to the later
//! API slices. A row is keyed by `(organization_id, kind)`, with the nil UUID
//! representing deployment/site scope. Documents have an explicit `v` field
//! and are validated and canonicalized before they reach either backend.
//!
//! Mapping diffs use arrays of `{given, gets}` entries rather than JSON maps.
//! Adds are applied before removes, duplicate values are removed, and a key
//! whose last value is removed remains present with `gets: []`.

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{Mutex, MutexGuard},
};

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::PgPool;
use uuid::Uuid;

/// Schema version written by this module.
pub const IDPSYNC_DOCUMENT_VERSION: u32 = 1;
/// The nil UUID used by the existing site-role sentinel convention.
pub const IDPSYNC_SITE_ORGANIZATION_ID: Uuid = Uuid::nil();

/// The closed `idpsync_settings.kind` vocabulary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SettingsKind {
    OrganizationSync,
    GroupSync,
    RoleSync,
}

impl SettingsKind {
    /// All supported kinds, in stable order.
    pub const ALL: [Self; 3] = [Self::OrganizationSync, Self::GroupSync, Self::RoleSync];

    /// Database/wire spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OrganizationSync => "organization_sync",
            Self::GroupSync => "group_sync",
            Self::RoleSync => "role_sync",
        }
    }

    /// Parse a database/wire spelling.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "organization_sync" => Some(Self::OrganizationSync),
            "group_sync" => Some(Self::GroupSync),
            "role_sync" => Some(Self::RoleSync),
            _ => None,
        }
    }
}

impl std::fmt::Display for SettingsKind {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// One mapping entry. `gets` may be empty; that is meaningful and is retained
/// when a diff removes the final value for `given`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MappingEntry {
    pub given: String,
    #[serde(default)]
    pub gets: Vec<String>,
}

/// A mapping patch. Both lists are applied in the order adds, then removes.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MappingDiff {
    #[serde(default)]
    pub add: Vec<MappingEntry>,
    #[serde(default)]
    pub remove: Vec<MappingEntry>,
}

/// Deployment-scoped organization synchronization document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OrganizationSyncDocument {
    #[serde(rename = "v")]
    pub version: u32,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub field: Option<String>,
    #[serde(default)]
    pub mapping: Vec<MappingEntry>,
    #[serde(default)]
    pub assign_default: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_organization: Option<String>,
    #[serde(default)]
    pub suspend_unassigned: bool,
}

impl Default for OrganizationSyncDocument {
    fn default() -> Self {
        Self {
            version: IDPSYNC_DOCUMENT_VERSION,
            enabled: false,
            field: None,
            mapping: Vec::new(),
            assign_default: false,
            default_organization: None,
            suspend_unassigned: false,
        }
    }
}

/// Deployment default or organization override for group synchronization.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GroupSyncDocument {
    #[serde(rename = "v")]
    pub version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub field: Option<String>,
    #[serde(default)]
    pub mapping: Vec<MappingEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub regex_filter: Option<String>,
    #[serde(default)]
    pub auto_create_missing_groups: bool,
}

impl Default for GroupSyncDocument {
    fn default() -> Self {
        Self {
            version: IDPSYNC_DOCUMENT_VERSION,
            field: None,
            mapping: Vec::new(),
            regex_filter: None,
            auto_create_missing_groups: false,
        }
    }
}

/// Organization-scoped role synchronization document. Deployment role-sync
/// rows are intentionally not writable through this store.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoleSyncDocument {
    #[serde(rename = "v")]
    pub version: u32,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub field: Option<String>,
    #[serde(default)]
    pub mapping: Vec<MappingEntry>,
}

impl Default for RoleSyncDocument {
    fn default() -> Self {
        Self {
            version: IDPSYNC_DOCUMENT_VERSION,
            enabled: false,
            field: None,
            mapping: Vec::new(),
        }
    }
}

/// A typed document, tagged by its database `kind` rather than by a JSON enum
/// tag. The JSONB value itself remains the plain document object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SettingsDocument {
    OrganizationSync(OrganizationSyncDocument),
    GroupSync(GroupSyncDocument),
    RoleSync(RoleSyncDocument),
}

impl SettingsDocument {
    #[must_use]
    pub const fn kind(&self) -> SettingsKind {
        match self {
            Self::OrganizationSync(_) => SettingsKind::OrganizationSync,
            Self::GroupSync(_) => SettingsKind::GroupSync,
            Self::RoleSync(_) => SettingsKind::RoleSync,
        }
    }

    /// An empty v1 document for the first write or a mapping diff on a missing
    /// row.
    #[must_use]
    pub fn empty(kind: SettingsKind) -> Self {
        match kind {
            SettingsKind::OrganizationSync => {
                Self::OrganizationSync(OrganizationSyncDocument::default())
            }
            SettingsKind::GroupSync => Self::GroupSync(GroupSyncDocument::default()),
            SettingsKind::RoleSync => Self::RoleSync(RoleSyncDocument::default()),
        }
    }

    /// Decode and validate a stored JSON object for `kind`.
    ///
    /// # Errors
    /// Returns an error for malformed JSON shape, unknown fields, an unknown
    /// schema version, invalid claim paths/mappings, or a kind mismatch.
    pub fn from_value(kind: SettingsKind, value: Value) -> Result<Self, DocumentError> {
        let document = match kind {
            SettingsKind::OrganizationSync => Self::OrganizationSync(
                serde_json::from_value(value).map_err(DocumentError::from_json)?,
            ),
            SettingsKind::GroupSync => {
                Self::GroupSync(serde_json::from_value(value).map_err(DocumentError::from_json)?)
            }
            SettingsKind::RoleSync => {
                Self::RoleSync(serde_json::from_value(value).map_err(DocumentError::from_json)?)
            }
        };
        document.validated()
    }

    /// Serialize the canonical document, including its explicit `v` field.
    ///
    /// # Errors
    /// Returns validation or serialization failure.
    pub fn to_value(&self) -> Result<Value, DocumentError> {
        let document = self.clone().validated()?;
        match document {
            Self::OrganizationSync(document) => {
                serde_json::to_value(document).map_err(DocumentError::from_json)
            }
            Self::GroupSync(document) => {
                serde_json::to_value(document).map_err(DocumentError::from_json)
            }
            Self::RoleSync(document) => {
                serde_json::to_value(document).map_err(DocumentError::from_json)
            }
        }
    }

    /// Validate and canonicalize a document without performing I/O.
    ///
    /// # Errors
    /// Returns the first validation failure.
    pub fn validated(self) -> Result<Self, DocumentError> {
        match self {
            Self::OrganizationSync(document) => Ok(Self::OrganizationSync(document.validated()?)),
            Self::GroupSync(document) => Ok(Self::GroupSync(document.validated()?)),
            Self::RoleSync(document) => Ok(Self::RoleSync(document.validated()?)),
        }
    }

    /// Apply a mapping patch to this document, preserving all non-mapping
    /// fields and retaining empty mapping lists.
    ///
    /// # Errors
    /// Returns validation failure; the receiver is left unchanged on error.
    pub fn apply_diff(&mut self, diff: &MappingDiff) -> Result<(), DocumentError> {
        let mut validated = self.clone().validated()?;
        match &mut validated {
            Self::OrganizationSync(document) => {
                apply_mapping_diff(&mut document.mapping, diff)?;
            }
            Self::GroupSync(document) => apply_mapping_diff(&mut document.mapping, diff)?,
            Self::RoleSync(document) => apply_mapping_diff(&mut document.mapping, diff)?,
        }
        *self = validated;
        Ok(())
    }

    /// The mapping array for audit/diff callers.
    #[must_use]
    pub fn mapping(&self) -> &[MappingEntry] {
        match self {
            Self::OrganizationSync(document) => &document.mapping,
            Self::GroupSync(document) => &document.mapping,
            Self::RoleSync(document) => &document.mapping,
        }
    }
}

/// Validation failure for a settings document or mapping patch.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DocumentError {
    #[error("unsupported IdP-sync document version {0}")]
    UnsupportedVersion(u32),
    #[error("IdP-sync document kind does not match the requested kind")]
    KindMismatch,
    #[error("invalid IdP-sync document: {0}")]
    Invalid(String),
}

impl DocumentError {
    fn from_json(error: serde_json::Error) -> Self {
        Self::Invalid(error.to_string())
    }
}

fn check_version(version: u32) -> Result<(), DocumentError> {
    if version == IDPSYNC_DOCUMENT_VERSION {
        Ok(())
    } else {
        Err(DocumentError::UnsupportedVersion(version))
    }
}

fn validate_name(value: &str, field: &str) -> Result<(), DocumentError> {
    if value.trim().is_empty() {
        Err(DocumentError::Invalid(format!("{field} must not be empty")))
    } else if value != value.trim() {
        Err(DocumentError::Invalid(format!(
            "{field} must not have surrounding whitespace"
        )))
    } else {
        Ok(())
    }
}

fn validate_optional_name(value: Option<&str>, field: &str) -> Result<(), DocumentError> {
    value.map_or(Ok(()), |value| validate_name(value, field))
}

fn validate_claim_path(value: &str) -> Result<(), DocumentError> {
    if value.is_empty()
        || value != value.trim()
        || value
            .split('.')
            .any(|segment| segment.is_empty() || segment.trim().is_empty())
    {
        return Err(DocumentError::Invalid(format!(
            "claim field '{value}' must be a non-empty dotted path"
        )));
    }
    Ok(())
}

fn validate_optional_claim_path(value: Option<&str>) -> Result<(), DocumentError> {
    value.map_or(Ok(()), validate_claim_path)
}

fn validate_mapping_entry(entry: &MappingEntry) -> Result<(), DocumentError> {
    validate_name(&entry.given, "mapping given")?;
    for value in &entry.gets {
        validate_name(value, "mapping gets")?;
    }
    Ok(())
}

/// Canonicalize a mapping array: one entry per `given`, sorted by `given`,
/// with sorted/deduplicated `gets`. Empty `gets` entries are retained.
///
/// # Errors
/// Returns an error for empty names or surrounding whitespace.
pub fn canonicalize_mapping(entries: &[MappingEntry]) -> Result<Vec<MappingEntry>, DocumentError> {
    let mut values = BTreeMap::<String, BTreeSet<String>>::new();
    for entry in entries {
        validate_mapping_entry(entry)?;
        values
            .entry(entry.given.clone())
            .or_default()
            .extend(entry.gets.iter().cloned());
    }
    Ok(values
        .into_iter()
        .map(|(given, gets)| MappingEntry {
            given,
            gets: gets.into_iter().collect(),
        })
        .collect())
}

fn mapping_map(
    entries: &[MappingEntry],
) -> Result<BTreeMap<String, BTreeSet<String>>, DocumentError> {
    let canonical = canonicalize_mapping(entries)?;
    Ok(canonical
        .into_iter()
        .map(|entry| (entry.given, entry.gets.into_iter().collect()))
        .collect())
}

fn mapping_entries(values: BTreeMap<String, BTreeSet<String>>) -> Vec<MappingEntry> {
    values
        .into_iter()
        .map(|(given, gets)| MappingEntry {
            given,
            gets: gets.into_iter().collect(),
        })
        .collect()
}

/// Apply a mapping diff with adds before removes. An exact value present in
/// both lists is removed; if that was the final value, the `given` key remains
/// with an empty `gets` list.
///
/// # Errors
/// Returns validation failure and leaves `mapping` unchanged on error.
pub fn apply_mapping_diff(
    mapping: &mut Vec<MappingEntry>,
    diff: &MappingDiff,
) -> Result<(), DocumentError> {
    let mut values = mapping_map(mapping)?;
    for entry in &diff.add {
        validate_mapping_entry(entry)?;
        values
            .entry(entry.given.clone())
            .or_default()
            .extend(entry.gets.iter().cloned());
    }
    for entry in &diff.remove {
        validate_mapping_entry(entry)?;
        if let Some(existing) = values.get_mut(&entry.given) {
            for value in &entry.gets {
                existing.remove(value);
            }
        }
    }
    *mapping = mapping_entries(values);
    Ok(())
}

impl OrganizationSyncDocument {
    fn validated(mut self) -> Result<Self, DocumentError> {
        check_version(self.version)?;
        validate_optional_claim_path(self.field.as_deref())?;
        validate_optional_name(self.default_organization.as_deref(), "default_organization")?;
        if self.assign_default && self.default_organization.is_none() {
            return Err(DocumentError::Invalid(
                "assign_default requires default_organization".to_owned(),
            ));
        }
        self.mapping = canonicalize_mapping(&self.mapping)?;
        Ok(self)
    }
}

impl GroupSyncDocument {
    fn validated(mut self) -> Result<Self, DocumentError> {
        check_version(self.version)?;
        validate_optional_claim_path(self.field.as_deref())?;
        if let Some(filter) = self.regex_filter.as_deref() {
            regex::Regex::new(filter).map_err(|error| {
                DocumentError::Invalid(format!("regex_filter is invalid: {error}"))
            })?;
        }
        self.mapping = canonicalize_mapping(&self.mapping)?;
        Ok(self)
    }
}

impl RoleSyncDocument {
    fn validated(mut self) -> Result<Self, DocumentError> {
        check_version(self.version)?;
        validate_optional_claim_path(self.field.as_deref())?;
        self.mapping = canonicalize_mapping(&self.mapping)?;
        Ok(self)
    }
}

/// A stored settings row, including the revision returned to API callers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SettingsRecord {
    pub organization_id: Uuid,
    pub kind: SettingsKind,
    pub document: SettingsDocument,
    pub revision: i64,
    pub updated_by: Uuid,
    pub updated_at: DateTime<Utc>,
}

/// Errors shared by Postgres and in-memory stores.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum StoreError {
    #[error("IdP-sync revision conflict: expected {expected}, found {actual}")]
    RevisionConflict { expected: i64, actual: i64 },
    #[error("invalid IdP-sync settings revision {0}")]
    InvalidRevision(i64),
    #[error("invalid IdP-sync settings scope: {0}")]
    InvalidScope(String),
    #[error("invalid IdP-sync document: {0}")]
    InvalidDocument(#[from] DocumentError),
    #[error("IdP-sync revision overflow")]
    RevisionOverflow,
    #[error("IdP-sync settings store failure: {0}")]
    Database(String),
}

impl From<sqlx::Error> for StoreError {
    fn from(error: sqlx::Error) -> Self {
        Self::Database(error.to_string())
    }
}

/// Enforce the scope vocabulary structurally. Deployment rows may contain
/// organization-sync settings and group-sync defaults; organization rows may
/// contain group/role overrides. In particular, role sync never writes the
/// nil site sentinel.
///
/// # Errors
/// Returns [`StoreError::InvalidScope`] for a cross-scope request.
pub fn validate_scope(organization_id: Uuid, kind: SettingsKind) -> Result<(), StoreError> {
    let site = organization_id == IDPSYNC_SITE_ORGANIZATION_ID;
    let valid = match kind {
        SettingsKind::OrganizationSync => site,
        SettingsKind::GroupSync => true,
        SettingsKind::RoleSync => !site,
    };
    if valid {
        Ok(())
    } else {
        Err(StoreError::InvalidScope(format!(
            "{kind} is not writable for organization_id {organization_id}"
        )))
    }
}

fn prepare_write(
    organization_id: Uuid,
    kind: SettingsKind,
    expected_revision: i64,
    document: SettingsDocument,
) -> Result<SettingsDocument, StoreError> {
    validate_scope(organization_id, kind)?;
    if expected_revision < 0 {
        return Err(StoreError::InvalidRevision(expected_revision));
    }
    if document.kind() != kind {
        return Err(DocumentError::KindMismatch.into());
    }
    Ok(document.validated()?)
}

fn check_revision(expected: i64, actual: i64) -> Result<(), StoreError> {
    if expected == actual {
        Ok(())
    } else {
        Err(StoreError::RevisionConflict { expected, actual })
    }
}

fn next_revision(revision: i64) -> Result<i64, StoreError> {
    revision.checked_add(1).ok_or(StoreError::RevisionOverflow)
}

/// Storage contract used by later API slices. `expected_revision = 0` means
/// insert-only; a positive value means update-only compare-and-swap. A conflict
/// carries the currently observed revision (or zero when no row exists).
#[async_trait]
pub trait IdpSyncSettingsStore: Send + Sync {
    /// Read one deployment or organization row.
    async fn get(
        &self,
        organization_id: Uuid,
        kind: SettingsKind,
    ) -> Result<Option<SettingsRecord>, StoreError>;

    /// Insert or replace a document using revision compare-and-swap.
    async fn put(
        &self,
        organization_id: Uuid,
        kind: SettingsKind,
        expected_revision: i64,
        document: SettingsDocument,
        updated_by: Uuid,
    ) -> Result<SettingsRecord, StoreError>;

    /// Read-modify-write a mapping patch under the same revision CAS. The
    /// default implementation deliberately uses `get` + `put`: concurrent
    /// callers that read the same revision cannot both commit. The Postgres
    /// implementation additionally holds `FOR UPDATE` through the write in one
    /// transaction so its old side is stable for the later audit slice.
    async fn apply_mapping_diff(
        &self,
        organization_id: Uuid,
        kind: SettingsKind,
        expected_revision: i64,
        diff: MappingDiff,
        updated_by: Uuid,
    ) -> Result<SettingsRecord, StoreError> {
        let current = self.get(organization_id, kind).await?;
        let (revision, mut document) = match current {
            Some(record) => (record.revision, record.document),
            None => (0, SettingsDocument::empty(kind)),
        };
        check_revision(expected_revision, revision)?;
        document.apply_diff(&diff)?;
        self.put(
            organization_id,
            kind,
            expected_revision,
            document,
            updated_by,
        )
        .await
    }
}

const SELECT_SETTINGS_SQL: &str = "SELECT organization_id, kind, document::text AS document, \
     revision, updated_by, updated_at FROM idpsync_settings \
     WHERE organization_id = $1 AND kind = $2";
const SELECT_SETTINGS_FOR_UPDATE_SQL: &str = "SELECT organization_id, kind, document::text AS document, \
     revision, updated_by, updated_at FROM idpsync_settings \
     WHERE organization_id = $1 AND kind = $2 FOR UPDATE";
const INSERT_SETTINGS_SQL: &str = "INSERT INTO idpsync_settings \
     (organization_id, kind, document, revision, updated_by, updated_at) \
     VALUES ($1, $2, $3::jsonb, 1, $4, now()) \
     ON CONFLICT (organization_id, kind) DO NOTHING \
     RETURNING organization_id, kind, document::text AS document, revision, updated_by, updated_at";
const UPDATE_SETTINGS_SQL: &str = "UPDATE idpsync_settings \
     SET document = $3::jsonb, revision = revision + 1, updated_by = $4, updated_at = now() \
     WHERE organization_id = $1 AND kind = $2 AND revision = $5 \
     RETURNING organization_id, kind, document::text AS document, revision, updated_by, updated_at";
const SELECT_REVISION_SQL: &str = "SELECT revision FROM idpsync_settings \
     WHERE organization_id = $1 AND kind = $2";

#[derive(Debug, sqlx::FromRow)]
struct SettingsRow {
    organization_id: Uuid,
    kind: String,
    document: String,
    revision: i64,
    updated_by: Uuid,
    updated_at: DateTime<Utc>,
}

fn record_from_row(row: SettingsRow) -> Result<SettingsRecord, StoreError> {
    let kind = SettingsKind::parse(&row.kind).ok_or_else(|| {
        DocumentError::Invalid(format!("unknown stored settings kind '{}'", row.kind))
    })?;
    let value = serde_json::from_str(&row.document).map_err(DocumentError::from_json)?;
    Ok(SettingsRecord {
        organization_id: row.organization_id,
        kind,
        document: SettingsDocument::from_value(kind, value)?,
        revision: row.revision,
        updated_by: row.updated_by,
        updated_at: row.updated_at,
    })
}

/// Postgres-backed settings store.
#[derive(Clone)]
pub struct PgIdpSyncSettingsStore {
    pool: PgPool,
}

impl PgIdpSyncSettingsStore {
    #[must_use]
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    #[must_use]
    pub fn pool(&self) -> &PgPool {
        &self.pool
    }

    async fn current_revision(
        &self,
        organization_id: Uuid,
        kind: SettingsKind,
    ) -> Result<i64, StoreError> {
        Ok(sqlx::query_scalar::<_, i64>(SELECT_REVISION_SQL)
            .bind(organization_id)
            .bind(kind.as_str())
            .fetch_optional(&self.pool)
            .await?
            .unwrap_or(0))
    }
}

impl std::fmt::Debug for PgIdpSyncSettingsStore {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("PgIdpSyncSettingsStore")
    }
}

#[async_trait]
impl IdpSyncSettingsStore for PgIdpSyncSettingsStore {
    async fn get(
        &self,
        organization_id: Uuid,
        kind: SettingsKind,
    ) -> Result<Option<SettingsRecord>, StoreError> {
        validate_scope(organization_id, kind)?;
        let row = sqlx::query_as::<_, SettingsRow>(SELECT_SETTINGS_SQL)
            .bind(organization_id)
            .bind(kind.as_str())
            .fetch_optional(&self.pool)
            .await?;
        row.map(record_from_row).transpose()
    }

    async fn put(
        &self,
        organization_id: Uuid,
        kind: SettingsKind,
        expected_revision: i64,
        document: SettingsDocument,
        updated_by: Uuid,
    ) -> Result<SettingsRecord, StoreError> {
        let document = prepare_write(organization_id, kind, expected_revision, document)?;
        let document = document.to_value()?.to_string();
        let row = if expected_revision == 0 {
            sqlx::query_as::<_, SettingsRow>(INSERT_SETTINGS_SQL)
                .bind(organization_id)
                .bind(kind.as_str())
                .bind(document)
                .bind(updated_by)
                .fetch_optional(&self.pool)
                .await?
        } else {
            sqlx::query_as::<_, SettingsRow>(UPDATE_SETTINGS_SQL)
                .bind(organization_id)
                .bind(kind.as_str())
                .bind(document)
                .bind(updated_by)
                .bind(expected_revision)
                .fetch_optional(&self.pool)
                .await?
        };
        if let Some(row) = row {
            return record_from_row(row);
        }
        let actual = self.current_revision(organization_id, kind).await?;
        Err(StoreError::RevisionConflict {
            expected: expected_revision,
            actual,
        })
    }

    async fn apply_mapping_diff(
        &self,
        organization_id: Uuid,
        kind: SettingsKind,
        expected_revision: i64,
        diff: MappingDiff,
        updated_by: Uuid,
    ) -> Result<SettingsRecord, StoreError> {
        validate_scope(organization_id, kind)?;
        if expected_revision < 0 {
            return Err(StoreError::InvalidRevision(expected_revision));
        }
        let mut tx = self.pool.begin().await?;
        let result: Result<SettingsRecord, StoreError> = async {
            let row = sqlx::query_as::<_, SettingsRow>(SELECT_SETTINGS_FOR_UPDATE_SQL)
                .bind(organization_id)
                .bind(kind.as_str())
                .fetch_optional(&mut *tx)
                .await?;
            let (revision, mut document) = match row {
                Some(row) => {
                    let record = record_from_row(row)?;
                    (record.revision, record.document)
                }
                None => (0, SettingsDocument::empty(kind)),
            };
            check_revision(expected_revision, revision)?;
            document.apply_diff(&diff)?;
            let document = document.to_value()?.to_string();
            let row = if expected_revision == 0 {
                sqlx::query_as::<_, SettingsRow>(INSERT_SETTINGS_SQL)
                    .bind(organization_id)
                    .bind(kind.as_str())
                    .bind(document)
                    .bind(updated_by)
                    .fetch_optional(&mut *tx)
                    .await?
            } else {
                sqlx::query_as::<_, SettingsRow>(UPDATE_SETTINGS_SQL)
                    .bind(organization_id)
                    .bind(kind.as_str())
                    .bind(document)
                    .bind(updated_by)
                    .bind(expected_revision)
                    .fetch_optional(&mut *tx)
                    .await?
            };
            if let Some(row) = row {
                return record_from_row(row);
            }
            // A concurrent first insert may have won while this transaction
            // was waiting. Read its committed revision through this transaction
            // and report the same conflict shape as a direct put.
            let actual = sqlx::query_scalar::<_, i64>(SELECT_REVISION_SQL)
                .bind(organization_id)
                .bind(kind.as_str())
                .fetch_optional(&mut *tx)
                .await?
                .unwrap_or(0);
            Err(StoreError::RevisionConflict {
                expected: expected_revision,
                actual,
            })
        }
        .await;
        match result {
            Ok(record) => {
                tx.commit().await?;
                Ok(record)
            }
            Err(error) => {
                let _ = tx.rollback().await;
                Err(error)
            }
        }
    }
}

/// Process-lifetime in-memory store with the same CAS and scope semantics as
/// Postgres. A single mutex is the serialization point for read/modify/write
/// callers as well as direct writes.
#[derive(Default)]
pub struct InMemoryIdpSyncSettingsStore {
    rows: Mutex<BTreeMap<(Uuid, SettingsKind), SettingsRecord>>,
}

impl InMemoryIdpSyncSettingsStore {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> MutexGuard<'_, BTreeMap<(Uuid, SettingsKind), SettingsRecord>> {
        self.rows
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

impl std::fmt::Debug for InMemoryIdpSyncSettingsStore {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("InMemoryIdpSyncSettingsStore")
    }
}

#[async_trait]
impl IdpSyncSettingsStore for InMemoryIdpSyncSettingsStore {
    async fn get(
        &self,
        organization_id: Uuid,
        kind: SettingsKind,
    ) -> Result<Option<SettingsRecord>, StoreError> {
        validate_scope(organization_id, kind)?;
        Ok(self.lock().get(&(organization_id, kind)).cloned())
    }

    async fn put(
        &self,
        organization_id: Uuid,
        kind: SettingsKind,
        expected_revision: i64,
        document: SettingsDocument,
        updated_by: Uuid,
    ) -> Result<SettingsRecord, StoreError> {
        let document = prepare_write(organization_id, kind, expected_revision, document)?;
        let mut rows = self.lock();
        let key = (organization_id, kind);
        if let Some(current) = rows.get(&key).cloned() {
            check_revision(expected_revision, current.revision)?;
            let record = SettingsRecord {
                organization_id,
                kind,
                document,
                revision: next_revision(current.revision)?,
                updated_by,
                updated_at: Utc::now(),
            };
            rows.insert(key, record.clone());
            Ok(record)
        } else {
            check_revision(expected_revision, 0)?;
            let record = SettingsRecord {
                organization_id,
                kind,
                document,
                revision: 1,
                updated_by,
                updated_at: Utc::now(),
            };
            rows.insert(key, record.clone());
            Ok(record)
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use libredev_db::testutil::TestPg;
    use serde_json::json;

    use super::*;

    fn entry(given: &str, gets: &[&str]) -> MappingEntry {
        MappingEntry {
            given: given.to_owned(),
            gets: gets.iter().map(|value| (*value).to_owned()).collect(),
        }
    }

    fn organization_document() -> SettingsDocument {
        SettingsDocument::OrganizationSync(OrganizationSyncDocument {
            enabled: true,
            field: Some("identity.orgs".to_owned()),
            mapping: vec![entry("engineering", &["engineering-org"])],
            assign_default: true,
            default_organization: Some("default-org".to_owned()),
            ..OrganizationSyncDocument::default()
        })
    }

    fn group_document(label: &str) -> SettingsDocument {
        SettingsDocument::GroupSync(GroupSyncDocument {
            field: Some("identity.groups".to_owned()),
            mapping: vec![entry(label, &[label])],
            ..GroupSyncDocument::default()
        })
    }

    fn role_document() -> SettingsDocument {
        SettingsDocument::RoleSync(RoleSyncDocument {
            enabled: true,
            field: Some("identity.groups".to_owned()),
            mapping: vec![entry("staff", &["member"])],
            ..RoleSyncDocument::default()
        })
    }

    #[test]
    fn valid_documents_are_versioned_and_canonicalized() {
        let document = SettingsDocument::from_value(
            SettingsKind::GroupSync,
            json!({
                "v": 1,
                "field": "identity.groups",
                "mapping": [
                    {"given": "z", "gets": ["last", "last"]},
                    {"given": "a", "gets": []},
                    {"given": "z", "gets": ["first"]}
                ],
                "regex_filter": "^staff/",
                "auto_create_missing_groups": true
            }),
        )
        .expect("valid group document");
        assert_eq!(document.kind(), SettingsKind::GroupSync);
        assert_eq!(
            document.mapping(),
            vec![entry("a", &[]), entry("z", &["first", "last"])]
        );
        let value = document.to_value().expect("serialize canonical document");
        assert_eq!(value["v"], 1);
        assert_eq!(value["mapping"][0]["gets"], json!([]));

        for kind in SettingsKind::ALL {
            let empty = SettingsDocument::empty(kind);
            let encoded = empty.to_value().expect("empty document serializes");
            assert_eq!(encoded["v"], 1);
            assert_eq!(SettingsDocument::from_value(kind, encoded).unwrap(), empty);
        }
    }

    #[test]
    fn invalid_documents_fail_closed() {
        let cases = [
            json!({"v": 2}),
            json!({"v": 1, "field": ""}),
            json!({"v": 1, "field": "identity..groups"}),
            json!({"v": 1, "mapping": [{"given": "", "gets": ["x"]}]}),
            json!({"v": 1, "mapping": [{"given": "x", "gets": [""]}]}),
            json!({"v": 1, "regex_filter": "["}),
            json!({"v": 1, "unknown": true}),
        ];
        for value in cases {
            assert!(
                SettingsDocument::from_value(SettingsKind::GroupSync, value).is_err(),
                "invalid group document was accepted"
            );
        }
        assert!(
            SettingsDocument::from_value(
                SettingsKind::OrganizationSync,
                json!({"v": 1, "assign_default": true}),
            )
            .is_err()
        );
        assert!(
            SettingsDocument::from_value(
                SettingsKind::RoleSync,
                json!({"v": 1, "enabled": true, "mapping": "not-an-array"}),
            )
            .is_err()
        );
    }

    #[test]
    fn mapping_diff_adds_before_removes_and_retains_empty_lists() {
        let mut mapping = vec![entry("a", &["one", "two"]), entry("b", &["x"])];
        let diff = MappingDiff {
            add: vec![
                entry("a", &["three"]),
                entry("c", &["new"]),
                entry("empty", &[]),
            ],
            remove: vec![
                entry("a", &["one", "three"]),
                entry("b", &["x"]),
                entry("c", &["new"]),
            ],
        };
        apply_mapping_diff(&mut mapping, &diff).expect("valid mapping diff");
        assert_eq!(
            mapping,
            vec![
                entry("a", &["two"]),
                entry("b", &[]),
                entry("c", &[]),
                entry("empty", &[]),
            ]
        );

        // A value in both lists is removed after the add, not resurrected.
        let mut both = vec![entry("same", &["old"])];
        apply_mapping_diff(
            &mut both,
            &MappingDiff {
                add: vec![entry("same", &["new"])],
                remove: vec![entry("same", &["new"])],
            },
        )
        .unwrap();
        assert_eq!(both, vec![entry("same", &["old"])]);
    }

    #[tokio::test]
    async fn memory_store_enforces_revisions_and_scope_isolation() {
        let store = InMemoryIdpSyncSettingsStore::new();
        let actor = Uuid::now_v7();
        let org_a = Uuid::now_v7();
        let org_b = Uuid::now_v7();

        let first = store
            .put(
                IDPSYNC_SITE_ORGANIZATION_ID,
                SettingsKind::OrganizationSync,
                0,
                organization_document(),
                actor,
            )
            .await
            .unwrap();
        assert_eq!(first.revision, 1);
        let conflict = store
            .put(
                IDPSYNC_SITE_ORGANIZATION_ID,
                SettingsKind::OrganizationSync,
                0,
                organization_document(),
                actor,
            )
            .await
            .unwrap_err();
        assert_eq!(
            conflict,
            StoreError::RevisionConflict {
                expected: 0,
                actual: 1
            }
        );
        let second = store
            .put(
                IDPSYNC_SITE_ORGANIZATION_ID,
                SettingsKind::OrganizationSync,
                1,
                organization_document(),
                actor,
            )
            .await
            .unwrap();
        assert_eq!(second.revision, 2);
        assert!(matches!(
            store
                .put(
                    IDPSYNC_SITE_ORGANIZATION_ID,
                    SettingsKind::OrganizationSync,
                    1,
                    organization_document(),
                    actor,
                )
                .await,
            Err(StoreError::RevisionConflict { actual: 2, .. })
        ));

        store
            .put(
                org_a,
                SettingsKind::GroupSync,
                0,
                group_document("a"),
                actor,
            )
            .await
            .unwrap();
        store
            .put(
                org_b,
                SettingsKind::GroupSync,
                0,
                group_document("b"),
                actor,
            )
            .await
            .unwrap();
        store
            .put(
                IDPSYNC_SITE_ORGANIZATION_ID,
                SettingsKind::GroupSync,
                0,
                group_document("site"),
                actor,
            )
            .await
            .unwrap();
        assert_eq!(
            store
                .get(IDPSYNC_SITE_ORGANIZATION_ID, SettingsKind::GroupSync)
                .await
                .unwrap()
                .unwrap()
                .document
                .mapping(),
            vec![entry("site", &["site"])]
        );
        assert_eq!(
            store
                .get(org_a, SettingsKind::GroupSync)
                .await
                .unwrap()
                .unwrap()
                .document
                .mapping(),
            vec![entry("a", &["a"])]
        );
        assert_eq!(
            store
                .get(org_b, SettingsKind::GroupSync)
                .await
                .unwrap()
                .unwrap()
                .document
                .mapping(),
            vec![entry("b", &["b"])]
        );
        assert!(
            store
                .get(org_a, SettingsKind::RoleSync)
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            store
                .put(
                    IDPSYNC_SITE_ORGANIZATION_ID,
                    SettingsKind::RoleSync,
                    0,
                    role_document(),
                    actor,
                )
                .await
                .is_err()
        );
        assert!(
            store
                .put(
                    org_a,
                    SettingsKind::OrganizationSync,
                    0,
                    organization_document(),
                    actor
                )
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn memory_store_concurrent_mapping_cas_has_one_winner() {
        let store = Arc::new(InMemoryIdpSyncSettingsStore::new());
        let actor = Uuid::now_v7();
        let org = Uuid::now_v7();
        store
            .put(org, SettingsKind::RoleSync, 0, role_document(), actor)
            .await
            .unwrap();

        let mut tasks = Vec::new();
        for role in ["admin", "auditor"] {
            let store = Arc::clone(&store);
            tasks.push(tokio::spawn(async move {
                store
                    .apply_mapping_diff(
                        org,
                        SettingsKind::RoleSync,
                        1,
                        MappingDiff {
                            add: vec![entry("staff", &[role])],
                            remove: Vec::new(),
                        },
                        actor,
                    )
                    .await
            }));
        }
        let mut results = Vec::new();
        for task in tasks {
            results.push(task.await.unwrap());
        }
        assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 1);
        assert_eq!(
            results
                .iter()
                .filter(|result| {
                    matches!(result, Err(StoreError::RevisionConflict { actual: 2, .. }))
                })
                .count(),
            1
        );
        let final_row = store
            .get(org, SettingsKind::RoleSync)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(final_row.revision, 2);
        assert_eq!(final_row.document.mapping().len(), 1);
    }

    #[tokio::test]
    async fn postgres_store_cas_and_isolation() {
        let migrations = libredev_db::bundled_migrations().expect("load migrations");
        let Some(pg) = TestPg::start_or_skip().await.expect("classify Postgres") else {
            return;
        };
        let fresh = pg.fresh_db("idpsync_settings_store").await.unwrap();
        let pool = fresh.pool().await.unwrap();
        libredev_db::migrate(&pool, &migrations, libredev_db::MigrateDirection::Up)
            .await
            .unwrap();
        let store = PgIdpSyncSettingsStore::new(pool.clone());
        let actor = Uuid::now_v7();
        let org_a = Uuid::now_v7();
        let org_b = Uuid::now_v7();

        let first = store
            .put(
                IDPSYNC_SITE_ORGANIZATION_ID,
                SettingsKind::OrganizationSync,
                0,
                organization_document(),
                actor,
            )
            .await
            .unwrap();
        assert_eq!(first.revision, 1);
        assert!(matches!(
            store
                .put(
                    IDPSYNC_SITE_ORGANIZATION_ID,
                    SettingsKind::OrganizationSync,
                    0,
                    organization_document(),
                    actor,
                )
                .await,
            Err(StoreError::RevisionConflict { actual: 1, .. })
        ));
        store
            .put(
                org_a,
                SettingsKind::GroupSync,
                0,
                group_document("a"),
                actor,
            )
            .await
            .unwrap();
        store
            .put(
                org_b,
                SettingsKind::GroupSync,
                0,
                group_document("b"),
                actor,
            )
            .await
            .unwrap();
        store
            .put(
                IDPSYNC_SITE_ORGANIZATION_ID,
                SettingsKind::GroupSync,
                0,
                group_document("site"),
                actor,
            )
            .await
            .unwrap();
        store
            .put(org_a, SettingsKind::RoleSync, 0, role_document(), actor)
            .await
            .unwrap();

        let mut tasks = Vec::new();
        for role in ["admin", "auditor"] {
            let store = store.clone();
            tasks.push(tokio::spawn(async move {
                store
                    .apply_mapping_diff(
                        org_a,
                        SettingsKind::RoleSync,
                        1,
                        MappingDiff {
                            add: vec![entry("staff", &[role])],
                            remove: Vec::new(),
                        },
                        actor,
                    )
                    .await
            }));
        }
        let mut results = Vec::new();
        for task in tasks {
            results.push(task.await.unwrap());
        }
        assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 1);
        assert_eq!(results.iter().filter(|result| result.is_err()).count(), 1);
        let final_row = store
            .get(org_a, SettingsKind::RoleSync)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(final_row.revision, 2);
        assert_eq!(
            store
                .get(org_b, SettingsKind::GroupSync)
                .await
                .unwrap()
                .unwrap()
                .document
                .mapping(),
            vec![entry("b", &["b"])]
        );
        assert_eq!(
            store
                .get(IDPSYNC_SITE_ORGANIZATION_ID, SettingsKind::GroupSync)
                .await
                .unwrap()
                .unwrap()
                .document
                .mapping(),
            vec![entry("site", &["site"])]
        );
        assert!(
            store
                .get(IDPSYNC_SITE_ORGANIZATION_ID, SettingsKind::RoleSync)
                .await
                .is_err()
        );

        fresh.destroy().await.unwrap();
    }
}
