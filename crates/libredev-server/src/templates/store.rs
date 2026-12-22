//! Template-domain persistence behind a store seam.
//!
//! [`SqlTemplateStore`] runs the real SQL (files de-duplication, the
//! version-plus-job enqueue transaction, and the activation guard).
//! [`InMemoryTemplateStore`] implements the same contract in memory so the
//! HTTP surface is unit-testable without PostgreSQL.

use std::collections::HashMap;
use std::sync::Mutex;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use libredev_proto::provisioner::v1 as pb;
use prost::Message as _;
use serde::Serialize;
use sqlx::{PgPool, Row as _};
use uuid::Uuid;

use crate::ApiError;

/// Content-addressed upload record (the `files` row; bytes stay in the
/// store). `inserted` reports a fresh row versus a de-duplicated hit.
#[derive(Debug, Clone, Serialize)]
pub struct FileRecord {
    pub id: Uuid,
    pub hash: String,
    pub mimetype: String,
    pub size: i64,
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
    pub active_version_id: Option<Uuid>,
    pub created_by: Uuid,
    pub deprecated_reason: String,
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
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Fields accepted when creating a template.
#[derive(Debug, Clone)]
pub struct NewTemplate {
    pub name: String,
    pub display_name: String,
    pub description: String,
    pub icon: String,
    pub provisioner: String,
}

/// Fields accepted when creating an import version.
#[derive(Debug, Clone, Default)]
pub struct NewVersion {
    /// Explicit version name; when absent the store assigns `auto-<n>`.
    pub name: Option<String>,
    pub message: String,
    /// Root `README.md` captured by archive validation (version readme).
    pub readme: Option<String>,
    /// User parameter values carried into the import payload.
    pub parameter_values: Vec<(String, String)>,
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

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("template store internal failure: {0}")]
    Internal(String),
    #[error("template resource conflict: {0}")]
    Conflict(String),
}

impl From<StoreError> for ApiError {
    fn from(error: StoreError) -> Self {
        match error {
            StoreError::Conflict(message) => Self::from(libredev_common::Error::conflict(message)),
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
    /// Insert (or de-duplicate) one content-addressed upload.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Internal`] on storage failure.
    async fn put_file(
        &self,
        created_by: Uuid,
        mimetype: &str,
        data: &[u8],
    ) -> Result<FileRecord, StoreError>;

    /// Load one file row plus its bytes.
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
}

/// Shared handle installed through the router extension or built from
/// `AppState::db`.
pub type TemplateStoreHandle = std::sync::Arc<dyn TemplateStore>;

// ---------------------------------------------------------------------------
// PostgreSQL implementation
// ---------------------------------------------------------------------------

const TEMPLATE_COLUMNS: &str = "id, organization_id, name, display_name, description, icon, \
                                provisioner::text AS provisioner, active_version_id, created_by, \
                                deprecated_reason, created_at, updated_at";
const VERSION_COLUMNS: &str = "v.id, v.template_id, v.organization_id, v.name, v.message, \
                               v.readme, v.source_file_id, v.import_job_id, v.archived, \
                               COALESCE(j.status::text, 'unknown') AS job_status, \
                               v.created_at, v.updated_at";
/// `INSERT ... RETURNING` cannot see `VERSION_COLUMNS`' join alias; fresh
/// rows carry the generated-status value for a just-created job.
const VERSION_RETURNING: &str = "id, template_id, organization_id, name, message, \
                                 readme, source_file_id, import_job_id, archived, \
                                 'pending' AS job_status, created_at, updated_at";

/// SQL-backed template store over the shared pool.
pub struct SqlTemplateStore {
    pool: PgPool,
}

impl SqlTemplateStore {
    #[must_use]
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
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
        active_version_id: row.try_get("active_version_id").map_err(sqlx_error)?,
        created_by: row.try_get("created_by").map_err(sqlx_error)?,
        deprecated_reason: row.try_get("deprecated_reason").map_err(sqlx_error)?,
        created_at: row.try_get("created_at").map_err(sqlx_error)?,
        updated_at: row.try_get("updated_at").map_err(sqlx_error)?,
    })
}

fn version_from_row(row: &sqlx::postgres::PgRow) -> Result<VersionRecord, StoreError> {
    let template_id: Option<Uuid> = row.try_get("template_id").map_err(sqlx_error)?;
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
        created_at: row.try_get("created_at").map_err(sqlx_error)?,
        updated_at: row.try_get("updated_at").map_err(sqlx_error)?,
    })
}

fn sqlx_error(error: sqlx::Error) -> StoreError {
    StoreError::Internal(error.to_string())
}

/// Build the prost `TemplateImportJob` payload stored in
/// `provisioner_jobs.payload` (the acquirer decodes the inner message).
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
                sensitive: false,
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

#[async_trait]
impl TemplateStore for SqlTemplateStore {
    async fn put_file(
        &self,
        created_by: Uuid,
        mimetype: &str,
        data: &[u8],
    ) -> Result<FileRecord, StoreError> {
        let hash = hex::encode(<sha2::Sha256 as sha2::Digest>::digest(data));
        // Content-addressed upsert: the (hash, kind) primary key makes a
        // duplicate upload a no-op that still returns the stored row, and
        // `xmax = 0` marks the inserting statement.
        let row = sqlx::query(
            "INSERT INTO files (hash, created_by, mimetype, data, kind) \
             VALUES ($1, $2, $3, $4, 0) \
             ON CONFLICT (hash, kind) DO UPDATE SET hash = EXCLUDED.hash \
             RETURNING id, $1::text AS hash, mimetype, octet_length(data)::bigint AS size, \
                       created_at, (xmax = 0) AS inserted",
        )
        .bind(&hash)
        .bind(created_by)
        .bind(mimetype)
        .bind(data)
        .fetch_one(&self.pool)
        .await
        .map_err(sqlx_error)?;
        Ok(FileRecord {
            id: row.try_get("id").map_err(sqlx_error)?,
            hash,
            mimetype: row.try_get("mimetype").map_err(sqlx_error)?,
            size: row.try_get("size").map_err(sqlx_error)?,
            inserted: row.try_get("inserted").map_err(sqlx_error)?,
        })
    }

    async fn file_with_data(&self, id: Uuid) -> Result<Option<(FileRecord, Vec<u8>)>, StoreError> {
        let row = sqlx::query(
            "SELECT id, hash, mimetype, octet_length(data)::bigint AS size, created_at, data \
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
        let row = sqlx::query(sqlx::AssertSqlSafe(format!(
            "INSERT INTO templates (organization_id, name, display_name, description, icon, \
             provisioner, created_by) \
             VALUES ($1, $2, $3, $4, $5, $6::provisioner_type, $7) \
             RETURNING {TEMPLATE_COLUMNS}"
        )))
        .bind(organization_id)
        .bind(&input.name)
        .bind(&input.display_name)
        .bind(&input.description)
        .bind(&input.icon)
        .bind(&input.provisioner)
        .bind(actor.id)
        .fetch_one(&self.pool)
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
        let version_id = Uuid::now_v7();
        let payload = import_job_payload(actor, template, organization, version_id, input);
        let job_input = import_job_input(template, version_id, input);
        let mut tx = self.pool.begin().await.map_err(sqlx_error)?;

        let name = match &input.name {
            Some(name) => name.clone(),
            None => next_auto_version_name(&mut tx, template.id).await?,
        };
        let readme = input.readme.clone().unwrap_or_default();

        // The daemon claims jobs, not files: the archive bytes are copied
        // into the job row and the `files` row stays the durable link.
        let job_id: Uuid = sqlx::query_scalar(
            "INSERT INTO provisioner_jobs (organization_id, initiator_id, initiator_kind, \
             initiator_name, job_type, provisioner, tags, input, template_source_archive, \
             payload) \
             VALUES ($1, $2, 'human', $3, 'template_version_import', $4::provisioner_type, \
                     '{}'::jsonb, $5, $6, $7) \
             RETURNING id",
        )
        .bind(template.organization_id)
        .bind(actor.id)
        .bind(&actor.username)
        .bind(&template.provisioner)
        .bind(&job_input)
        .bind(archive)
        .bind(&payload)
        .fetch_one(&mut *tx)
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
        .fetch_optional(&mut *tx)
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
                    "tags": {},
                })
                .to_string(),
            )
            .execute(&mut *tx)
            .await
            .map_err(sqlx_error)?;

        tx.commit().await.map_err(sqlx_error)?;
        let row =
            row.ok_or_else(|| StoreError::Internal("version insert returned no row".to_owned()))?;
        version_from_row(&row)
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

    async fn activate_version(
        &self,
        template_id: Uuid,
        version_id: Uuid,
    ) -> Result<ActivateOutcome, StoreError> {
        // The guard is part of the update so a concurrent job completion or
        // archival cannot slip between check and write (spec 04: only
        // succeeded, unarchived versions of the same template).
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
        .fetch_optional(&self.pool)
        .await
        .map_err(sqlx_error)?;
        if let Some(row) = updated {
            return Ok(ActivateOutcome::Applied(Box::new(template_from_row(&row)?)));
        }
        let template_exists: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM templates WHERE id = $1 AND deleted_at IS NULL)",
        )
        .bind(template_id)
        .fetch_one(&self.pool)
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
        .fetch_optional(&self.pool)
        .await
        .map_err(sqlx_error)?;
        match version {
            None => Ok(ActivateOutcome::VersionNotFound),
            Some((owner, _, _)) if owner != template_id => Ok(ActivateOutcome::VersionNotFound),
            Some(_) => Ok(ActivateOutcome::NotActivatable),
        }
    }
}

async fn next_auto_version_name(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    template_id: Uuid,
) -> Result<String, StoreError> {
    let max: Option<i32> = sqlx::query_scalar(
        "SELECT max(substring(name from '^auto-([0-9]+)$')::integer) FROM template_versions \
         WHERE template_id = $1",
    )
    .bind(template_id)
    .fetch_one(&mut **tx)
    .await
    .map_err(sqlx_error)?;
    Ok(format!("auto-{}", max.unwrap_or(0) + 1))
}

// ---------------------------------------------------------------------------
// In-memory implementation (unit tests)
// ---------------------------------------------------------------------------

#[derive(Default)]
struct InMemoryInner {
    files: HashMap<Uuid, (FileRecord, Vec<u8>)>,
    by_hash: HashMap<String, Uuid>,
    organizations: HashMap<Uuid, OrgRecord>,
    default_organization: Option<Uuid>,
    memberships: std::collections::BTreeSet<(Uuid, Uuid)>,
    templates: HashMap<Uuid, TemplateRecord>,
    versions: Vec<VersionRecord>,
    archived_versions: std::collections::BTreeSet<Uuid>,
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

    /// Mark one version archived (activation guard tests).
    pub fn archive_version(&self, version_id: Uuid) {
        let mut inner = self.lock();
        inner.archived_versions.insert(version_id);
        if let Some(version) = inner.versions.iter_mut().find(|v| v.id == version_id) {
            version.archived = true;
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
        _created_by: Uuid,
        mimetype: &str,
        data: &[u8],
    ) -> Result<FileRecord, StoreError> {
        let hash = hex::encode(<sha2::Sha256 as sha2::Digest>::digest(data));
        let mut inner = self.lock();
        if let Some(id) = inner.by_hash.get(&hash).copied() {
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
            inserted: true,
        };
        inner
            .files
            .insert(record.id, (record.clone(), data.to_vec()));
        inner.by_hash.insert(hash, record.id);
        Ok(record)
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
            active_version_id: None,
            created_by: actor.id,
            deprecated_reason: String::new(),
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
        if inner
            .versions
            .iter()
            .any(|version| version.template_id == template.id && version.name == name)
        {
            return Err(StoreError::Conflict(format!(
                "template version `{name}` already exists"
            )));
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
            created_at: now,
            updated_at: now,
        };
        inner.versions.push(version.clone());
        Ok(version)
    }

    async fn list_versions(&self, template_id: Uuid) -> Result<Vec<VersionRecord>, StoreError> {
        Ok(self
            .lock()
            .versions
            .iter()
            .filter(|version| version.template_id == template_id)
            .cloned()
            .collect())
    }

    async fn version(
        &self,
        template_id: Uuid,
        version_id: Uuid,
    ) -> Result<Option<VersionRecord>, StoreError> {
        Ok(self
            .lock()
            .versions
            .iter()
            .find(|version| version.template_id == template_id && version.id == version_id)
            .cloned())
    }

    async fn version_by_id(&self, version_id: Uuid) -> Result<Option<VersionRecord>, StoreError> {
        Ok(self
            .lock()
            .versions
            .iter()
            .find(|version| version.id == version_id)
            .cloned())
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

    fn template(org: Uuid) -> TemplateRecord {
        TemplateRecord {
            id: Uuid::now_v7(),
            organization_id: org,
            name: "docker".to_owned(),
            display_name: "Docker".to_owned(),
            description: String::new(),
            icon: String::new(),
            provisioner: "terraform".to_owned(),
            active_version_id: None,
            created_by: Uuid::now_v7(),
            deprecated_reason: String::new(),
            created_at: Utc::now(),
            updated_at: Utc::now(),
        }
    }

    #[tokio::test]
    async fn in_memory_store_roundtrips_files_and_activation_guards() {
        let store = InMemoryTemplateStore::new();
        let org = Uuid::now_v7();
        store.seed_organization(org, "default", true);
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
            parameter_values: vec![("image".to_owned(), "alpine".to_owned())],
        };
        let version_id = Uuid::now_v7();
        let payload = import_job_payload(&actor(), &template, &organization, version_id, &input);
        let decoded = pb::TemplateImportJob::decode(payload.as_slice()).expect("decode");
        let metadata = decoded.metadata.expect("metadata");
        assert_eq!(metadata.template_id, template.id.to_string());
        assert_eq!(metadata.template_version_id, version_id.to_string());
        assert_eq!(metadata.organization_name, "default");
        assert_eq!(metadata.workspace_owner_username, "ada");
        assert_eq!(decoded.user_variable_values.len(), 1);
        assert_eq!(decoded.user_variable_values[0].name, "image");
        assert_eq!(decoded.user_variable_values[0].value, "alpine");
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
}
