//! Authorized import/dry-run job control and log routes.
//!
//! These handlers deliberately use the existing provisionerd job rows and
//! cooperative cancellation store. Dry runs execute the daemon's existing
//! `TemplateDryRunJob` plan/graph path; they never create a workspace or apply
//! infrastructure.

use std::collections::BTreeMap;

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Extension, Json, Router};
use chrono::{DateTime, Utc};
use libredev_proto::provisioner::v1 as pb;
use libredev_types::jobs::{JobLog, JobStatus};
use libredev_types::templates::BuildParameter;
use prost::Message as _;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::{PgPool, Row as _};
use tower_http::add_extension::AddExtensionLayer;
use uuid::Uuid;

use crate::audit::{AuditAction, AuditEvent, AuditResource, AuditResourceType};
use crate::authn::AuthContext;
use crate::authn::store::Role;
use crate::authorization::{
    Acl, Action, Authz, Grant, Level, ResolvedActor, Resource, evaluate, resources,
};
use crate::builds::store as build_store;
use crate::builds::{
    DEFAULT_LOG_POLL, LogPollInterval, cancel_job_guard, cancel_provisioner_job,
    logs_response_after,
};
use crate::workspaces::store as workspace_store;
use crate::{ApiError, ApiResult, AppState};

use super::store::{PlanValue, SqlTemplateStore, TemplateStore as _, VersionRecord};

const SCOPE_TEMPLATE_MANAGE: &str = "template:manage";

#[derive(Debug, Clone, Serialize)]
pub struct ControlJobView {
    pub id: Uuid,
    pub template_version_id: Uuid,
    pub initiator_id: Uuid,
    pub status: JobStatus,
    #[serde(default)]
    pub tags: BTreeMap<String, String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    pub created_at: DateTime<Utc>,
    pub started_at: Option<DateTime<Utc>>,
    pub completed_at: Option<DateTime<Utc>>,
    pub canceled_at: Option<DateTime<Utc>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateDryRunBody {
    pub workspace_name: String,
    #[serde(default)]
    pub rich_parameter_values: Vec<BuildParameter>,
    /// Classic variables use LibreDev's existing map-shaped request convention.
    #[serde(default, alias = "user_variable_values")]
    pub variable_values: BTreeMap<String, String>,
    /// Provisioner routing tags for the dry-run job. Omitted inherits the
    /// version's import-job tags (the historical behavior); an explicit map
    /// — including an empty one — overrides that inheritance. The reserved
    /// `scope`/`owner` pair is re-pinned to the authenticated submitter and
    /// a foreign submitted owner is refused, exactly as on the import body.
    #[serde(default)]
    pub provisioner_tags: Option<libredev_provisionerd::tags::Tags>,
}

/// Conservative redaction: this body shape has no server-verified
/// sensitivity bits yet, so every submitted value stays out of `Debug`
/// output (mirrors `libredev_types::templates::BuildParameter`). Provisioner
/// tags are routing metadata, not secrets, and stay visible.
impl std::fmt::Debug for CreateDryRunBody {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("CreateDryRunBody")
            .field("workspace_name", &self.workspace_name)
            .field("rich_parameter_values", &"<redacted>")
            .field("variable_values", &"<redacted>")
            .field("provisioner_tags", &self.provisioner_tags)
            .finish()
    }
}

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/versions/{version_id}/resources", get(import_resources))
        .route(
            "/templates/{template_id}/versions/{version_id}/resources",
            get(nested_import_resources),
        )
        .route("/versions/{version_id}/logs", get(import_logs))
        .route(
            "/versions/{version_id}/cancel",
            post(cancel_import).patch(cancel_import),
        )
        .route("/versions/{version_id}/dry-run", post(create_dry_run))
        .route("/versions/{version_id}/dry-run/{job_id}", get(get_dry_run))
        .route(
            "/versions/{version_id}/dry-run/{job_id}/resources",
            get(dry_run_resources),
        )
        .route(
            "/templates/{template_id}/versions/{version_id}/dry-run/{job_id}/resources",
            get(nested_dry_run_resources),
        )
        .route(
            "/versions/{version_id}/dry-run/{job_id}/matched-provisioners",
            get(dry_run_matched_provisioners),
        )
        .route(
            "/templates/{template_id}/versions/{version_id}/dry-run/{job_id}/matched-provisioners",
            get(nested_dry_run_matched_provisioners),
        )
        .route(
            "/versions/{version_id}/dry-run/{job_id}/logs",
            get(dry_run_logs),
        )
        .route(
            "/versions/{version_id}/dry-run/{job_id}/cancel",
            post(cancel_dry_run).patch(cancel_dry_run),
        )
        .layer(AddExtensionLayer::new(LogPollInterval(DEFAULT_LOG_POLL)))
}

fn db_error(context: &'static str, error: sqlx::Error) -> ApiError {
    ApiError::from(libredev_common::Error::from_source(
        context,
        Box::new(error),
    ))
}

fn normalize_dry_run_tags(
    value: serde_json::Value,
    user_id: Uuid,
) -> Result<serde_json::Value, ApiError> {
    let tags: libredev_provisionerd::tags::Tags =
        serde_json::from_value(value).map_err(|error| {
            ApiError::from(libredev_common::Error::from_source(
                "decode dry-run tags",
                Box::new(error),
            ))
        })?;
    let user_id = user_id.to_string();
    let tags =
        libredev_provisionerd::tags::normalize_tags(&tags, Some(&user_id)).map_err(|error| {
            ApiError::from(libredev_common::Error::from_source(
                "normalize dry-run tags",
                Box::new(error),
            ))
        })?;
    serde_json::to_value(tags).map_err(|error| {
        ApiError::from(libredev_common::Error::from_source(
            "encode dry-run tags",
            Box::new(error),
        ))
    })
}

fn not_found() -> ApiError {
    ApiError::from(libredev_common::Error::not_found())
}

fn forbidden(message: &'static str) -> ApiError {
    ApiError::from(libredev_common::Error::forbidden(message))
}

fn conflict(message: &'static str) -> ApiError {
    ApiError::from(libredev_common::Error::conflict(message))
}

fn parse_job_status(raw: &str) -> JobStatus {
    match raw {
        "pending" => JobStatus::Pending,
        "running" => JobStatus::Running,
        "canceling" => JobStatus::Canceling,
        "succeeded" => JobStatus::Succeeded,
        "canceled" => JobStatus::Canceled,
        "failed" => JobStatus::Failed,
        _ => JobStatus::Unknown,
    }
}

fn job_from_row(
    row: &sqlx::postgres::PgRow,
    template_version_id: Uuid,
) -> ApiResult<ControlJobView> {
    let status: String = row
        .try_get("status")
        .map_err(|error| db_error("decode job status", error))?;
    let error: String = row
        .try_get("error")
        .map_err(|error| db_error("decode job error", error))?;
    let error_code: String = row
        .try_get("error_code")
        .map_err(|error| db_error("decode job error code", error))?;
    Ok(ControlJobView {
        id: row
            .try_get("id")
            .map_err(|error| db_error("decode job id", error))?,
        template_version_id,
        initiator_id: row
            .try_get("initiator_id")
            .map_err(|error| db_error("decode job initiator", error))?,
        status: parse_job_status(&status),
        tags: crate::provisioners::daemons::tags_from_value(
            &row.try_get("tags")
                .map_err(|error| db_error("decode job tags", error))?,
        ),
        error: (!error.is_empty()).then_some(error),
        error_code: (!error_code.is_empty()).then_some(error_code),
        created_at: row
            .try_get("created_at")
            .map_err(|error| db_error("decode job creation time", error))?,
        started_at: row
            .try_get("started_at")
            .map_err(|error| db_error("decode job start time", error))?,
        completed_at: row
            .try_get("completed_at")
            .map_err(|error| db_error("decode job completion time", error))?,
        canceled_at: row
            .try_get("canceled_at")
            .map_err(|error| db_error("decode job cancellation time", error))?,
    })
}

const JOB_COLUMNS: &str = "id, initiator_id, status::text AS status, tags, error, error_code, \
     created_at, started_at, completed_at, canceled_at";

async fn fetch_dry_run_job(
    pool: &PgPool,
    version_id: Uuid,
    job_id: Uuid,
) -> ApiResult<ControlJobView> {
    let row = sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT {JOB_COLUMNS} FROM provisioner_jobs
         WHERE id = $1 AND job_type = 'template_version_dry_run'
           AND input->>'template_version_id' = $2"
    )))
    .bind(job_id)
    .bind(version_id.to_string())
    .fetch_optional(pool)
    .await
    .map_err(|error| db_error("fetch template dry-run job", error))?
    .ok_or_else(not_found)?;
    job_from_row(&row, version_id)
}

async fn fetch_import_job(pool: &PgPool, job_id: Uuid) -> ApiResult<sqlx::postgres::PgRow> {
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT {JOB_COLUMNS} FROM provisioner_jobs
         WHERE id = $1 AND job_type = 'template_version_import'"
    )))
    .bind(job_id)
    .fetch_optional(pool)
    .await
    .map_err(|error| db_error("fetch template import job", error))?
    .ok_or_else(not_found)
}

async fn version_and_template(
    pool: &PgPool,
    version_id: Uuid,
) -> ApiResult<(VersionRecord, workspace_store::TemplateRow)> {
    let store = SqlTemplateStore::new(pool.clone());
    let version = store
        .version_by_id(version_id)
        .await?
        .ok_or_else(not_found)?;
    let template = workspace_store::fetch_template(pool, version.template_id)
        .await?
        .ok_or_else(not_found)?;
    Ok((version, template))
}

fn template_resource(template: &workspace_store::TemplateRow) -> Resource {
    Resource::new(resources::TEMPLATE)
        .with_id(template.id)
        .with_owner(template.created_by)
        .in_org(template.organization_id)
        .with_acl(Acl::from_columns(&template.user_acl, &template.group_acl))
}

/// Dry runs retain workspace RBAC, but carry a concrete row id for PAT scope
/// intersection. Creation uses the parent version id because no job exists
/// yet; reads and cancellation use the dry-run job id.
fn workspace_resource(organization_id: Uuid, owner_id: Uuid, resource_id: Uuid) -> Resource {
    Resource::new(resources::WORKSPACE)
        .with_id(resource_id)
        .in_org(organization_id)
        .with_owner(owner_id)
}

async fn resolve_with_owner_floor(
    pool: &PgPool,
    auth: &AuthContext,
    resource_type: &'static str,
) -> ApiResult<ResolvedActor> {
    let mut resolved = Authz::new(pool.clone())
        .resolve_user(auth.user.id, auth.user.role == Role::Owner)
        .await
        .map_err(|error| error.into_api_error())?;
    resolved.actor.scope = auth.authorization_scope();
    // Match the established workspace owner floor for template-owned resources
    // too. Explicit denies still win at the same level under `evaluate`.
    resolved
        .grants
        .push(Grant::allow(Level::User, resource_type, "*", None));
    Ok(resolved)
}

async fn authorize_template(
    pool: &PgPool,
    auth: &AuthContext,
    template: &workspace_store::TemplateRow,
    action: Action,
) -> ApiResult<()> {
    authorize_template_with_scope_policy(pool, auth, template, action, false).await
}

/// The import-resources route historically reports an allow-list miss as 403,
/// unlike the existence-hiding 404 used by the other control reads. Keep that
/// route-specific contract without weakening the scoped evaluation itself.
async fn authorize_template_with_scope_policy(
    pool: &PgPool,
    auth: &AuthContext,
    template: &workspace_store::TemplateRow,
    action: Action,
    scope_denied_as_forbidden: bool,
) -> ApiResult<()> {
    let resolved = resolve_with_owner_floor(pool, auth, resources::TEMPLATE).await?;
    let resource = template_resource(template);
    let decision = evaluate(&resolved.actor, &resolved.grants, action, &resource);
    if decision.is_allow() {
        return Ok(());
    }
    if scope_denied_as_forbidden
        && action == Action::Read
        && matches!(
            &decision,
            crate::authorization::Decision::Deny(reason)
                if reason.kind == crate::authorization::DenialKind::ScopeDenied
        )
    {
        return Err(forbidden("Token scope does not permit this operation."));
    }
    if action != Action::Read
        && evaluate(&resolved.actor, &resolved.grants, Action::Read, &resource).is_allow()
    {
        return Err(forbidden(
            "You do not have permission to update this template.",
        ));
    }
    Err(not_found())
}

async fn authorize_dry_run_workspace(
    pool: &PgPool,
    auth: &AuthContext,
    organization_id: Uuid,
    owner_id: Uuid,
    resource_id: Uuid,
    action: Action,
) -> ApiResult<()> {
    let resolved = resolve_with_owner_floor(pool, auth, resources::WORKSPACE).await?;
    let resource = workspace_resource(organization_id, owner_id, resource_id);
    if evaluate(&resolved.actor, &resolved.grants, action, &resource).is_allow() {
        return Ok(());
    }
    if action != Action::Read
        && evaluate(&resolved.actor, &resolved.grants, Action::Read, &resource).is_allow()
    {
        return Err(forbidden(
            "You do not have permission to update this workspace.",
        ));
    }
    Err(not_found())
}

async fn authorized_version(
    pool: &PgPool,
    auth: &AuthContext,
    version_id: Uuid,
    action: Action,
) -> ApiResult<(VersionRecord, workspace_store::TemplateRow)> {
    authorized_version_with_scope_policy(pool, auth, version_id, action, false).await
}

async fn authorized_version_with_scope_policy(
    pool: &PgPool,
    auth: &AuthContext,
    version_id: Uuid,
    action: Action,
    scope_denied_as_forbidden: bool,
) -> ApiResult<(VersionRecord, workspace_store::TemplateRow)> {
    auth.require_scope("read")?;
    let (version, template) = version_and_template(pool, version_id).await?;
    authorize_template_with_scope_policy(pool, auth, &template, action, scope_denied_as_forbidden)
        .await?;
    Ok((version, template))
}

/// `GET /versions/{version_id}/resources`: declared import resources, not a
/// workspace's live build rows. Template `read` RBAC and the `read` token scope
/// are required; sensitive declarations are masked by the projection.
async fn import_resources(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(version_id): Path<Uuid>,
) -> ApiResult<Json<Vec<libredev_types::resources::Resource>>> {
    import_resources_for_version(&state, &auth, version_id, None).await
}

/// Nested compatibility form. The template id is checked against the version's
/// owning template before any import payload is read.
async fn nested_import_resources(
    State(state): State<AppState>,
    auth: AuthContext,
    Path((raw_template, raw_version)): Path<(String, String)>,
) -> ApiResult<Json<Vec<libredev_types::resources::Resource>>> {
    let template_id = Uuid::parse_str(&raw_template).map_err(|_| not_found())?;
    let version_id = Uuid::parse_str(&raw_version).map_err(|_| not_found())?;
    import_resources_for_version(&state, &auth, version_id, Some(template_id)).await
}

async fn import_resources_for_version(
    state: &AppState,
    auth: &AuthContext,
    version_id: Uuid,
    expected_template_id: Option<Uuid>,
) -> ApiResult<Json<Vec<libredev_types::resources::Resource>>> {
    let pool = state.db.clone().ok_or_else(|| {
        ApiError::from(libredev_common::Error::unavailable(
            "Template resources require a database connection.",
        ))
    })?;
    let (version, template) =
        authorized_version_with_scope_policy(&pool, auth, version_id, Action::Read, true).await?;
    if version.template_id != template.id
        || expected_template_id.is_some_and(|expected| expected != template.id)
        || version.organization_id != template.organization_id
    {
        return Err(not_found());
    }
    if let Some(scope) = auth.authorization_scope()
        && !scope.permits(resources::TEMPLATE, Action::Read, Some(template.id))
    {
        return Err(forbidden("Token scope does not permit this operation."));
    }
    Ok(Json(
        super::resources::load_import_resources(&pool, version.id).await?,
    ))
}

async fn import_logs(
    State(state): State<AppState>,
    Extension(poll): Extension<LogPollInterval>,
    auth: AuthContext,
    Path(version_id): Path<Uuid>,
    Query(query): Query<crate::builds::LogQuery>,
    headers: HeaderMap,
) -> ApiResult<Response> {
    let pool = state.db.clone().ok_or_else(|| {
        ApiError::from(libredev_common::Error::unavailable(
            "Template logs require a database connection.",
        ))
    })?;
    let (version, _) = authorized_version(&pool, &auth, version_id, Action::Read).await?;
    let after = query.cursor(&headers)?;
    if query.follows() {
        Ok(logs_response_after(
            pool,
            version.import_job_id,
            poll.0,
            after,
        ))
    } else {
        let logs: Vec<JobLog> =
            build_store::fetch_logs(&pool, version.import_job_id, after).await?;
        Ok(Json(logs).into_response())
    }
}

async fn cancel_import(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(version_id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    let pool = state.db.clone().ok_or_else(|| {
        ApiError::from(libredev_common::Error::unavailable(
            "Template cancellation requires a database connection.",
        ))
    })?;
    auth.require_scope(SCOPE_TEMPLATE_MANAGE)?;
    let (version, template) = version_and_template(&pool, version_id).await?;
    authorize_template(&pool, &auth, &template, Action::Update).await?;
    let job = fetch_import_job(&pool, version.import_job_id).await?;
    let status: String = job
        .try_get("status")
        .map_err(|error| db_error("decode job status", error))?;
    let completed_at = job
        .try_get("completed_at")
        .map_err(|error| db_error("decode job completion time", error))?;
    let canceled_at = job
        .try_get("canceled_at")
        .map_err(|error| db_error("decode job cancellation time", error))?;
    cancel_job_guard(&status, completed_at, canceled_at)?;
    cancel_provisioner_job(&pool, version.import_job_id).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn create_dry_run(
    State(state): State<AppState>,
    auth: AuthContext,
    parts: axum::http::request::Parts,
    Path(version_id): Path<Uuid>,
    body: Result<Json<CreateDryRunBody>, axum::extract::rejection::JsonRejection>,
) -> ApiResult<(StatusCode, Json<ControlJobView>)> {
    let Json(body) = body.map_err(|error| {
        ApiError::from(
            libredev_common::Error::validation("Request body must be a valid dry-run document.")
                .with_detail(error.body_text()),
        )
    })?;
    let pool = state.db.clone().ok_or_else(|| {
        ApiError::from(libredev_common::Error::unavailable(
            "Template dry runs require a database connection.",
        ))
    })?;
    auth.require_scope("workspace:create")?;
    crate::workspaces::validate_workspace_name(&body.workspace_name)?;
    let (version, template) = version_and_template(&pool, version_id).await?;
    // Dry-run is workspace creation permission, not template membership or a
    // template-management shortcut.
    if auth.user.role != Role::Owner
        && !SqlTemplateStore::new(pool.clone())
            .is_member(auth.user.id, template.organization_id)
            .await?
    {
        return Err(not_found());
    }
    authorize_dry_run_workspace(
        &pool,
        &auth,
        template.organization_id,
        auth.user.id,
        version.id,
        Action::Create,
    )
    .await?;

    let import = sqlx::query(
        "SELECT provisioner::text AS provisioner, tags, template_source_archive, status::text AS status
         FROM provisioner_jobs WHERE id = $1 AND job_type = 'template_version_import'",
    )
    .bind(version.import_job_id)
    .fetch_optional(&pool)
    .await
    .map_err(|error| db_error("fetch import for dry run", error))?
    .ok_or_else(not_found)?;
    let import_status: String = import
        .try_get("status")
        .map_err(|error| db_error("decode import status", error))?;
    if import_status != "succeeded" {
        return Err(conflict("The template version import has not succeeded."));
    }
    if version.archived {
        return Err(conflict(
            "The template version is archived and cannot be planned or started.",
        ));
    }

    let job_id = Uuid::now_v7();
    let metadata = pb::Metadata {
        access_url: state
            .config
            .access_url
            .as_ref()
            .map_or_else(String::new, ToString::to_string),
        transition: pb::WorkspaceTransition::Start as i32,
        organization_id: template.organization_id.to_string(),
        workspace_name: body.workspace_name.clone(),
        template_id: template.id.to_string(),
        template_name: template.name.clone(),
        template_version_id: version.id.to_string(),
        workspace_owner_username: auth.user.username.clone(),
        workspace_owner_email: auth.user.email.clone(),
        ..Default::default()
    };
    // Sensitivity is resolved from the version's stored schemas and flagged
    // explicit values, not hardcoded. The daemon redacts flagged values
    // from streamed logs and resolved echoes, so every value that a real
    // start would treat as sensitive must arrive so marked; values the
    // request omits resolve to the same effective set a start build ships.
    let (rich_inputs, classic_inputs) = SqlTemplateStore::new(pool.clone())
        .plan_inputs(
            version.id,
            &body.rich_parameter_values,
            &body.variable_values,
        )
        .await?
        .ok_or_else(not_found)?;
    let payload = pb::TemplateDryRunJob {
        rich_parameter_values: rich_inputs.iter().map(PlanValue::to_proto).collect(),
        variable_values: classic_inputs.iter().map(PlanValue::to_proto).collect(),
        metadata: Some(metadata),
    }
    .encode_to_vec();
    let input = json!({
        "template_version_id": version.id,
        "workspace_name": body.workspace_name,
    });
    let provisioner: String = import
        .try_get("provisioner")
        .map_err(|error| db_error("decode import provisioner", error))?;
    // Effective claim tags: an explicit body map overrides the version's
    // import tags (spoofed reserved owners and invalid scopes refuse with
    // field-scoped 400s before the job exists); an omitted field inherits
    // them and re-pins the reserved pair, which is the historical path.
    let tags = match &body.provisioner_tags {
        Some(submitted) => {
            let pinned = super::job_tags::normalize_submitted_tags(submitted, auth.user.id)?;
            serde_json::to_value(pinned).map_err(|error| {
                ApiError::from(libredev_common::Error::from_source(
                    "encode dry-run tags",
                    Box::new(error),
                ))
            })?
        }
        None => {
            let tags: serde_json::Value = import
                .try_get("tags")
                .map_err(|error| db_error("decode import tags", error))?;
            normalize_dry_run_tags(tags, auth.user.id)?
        }
    };
    let archive: Vec<u8> = import
        .try_get("template_source_archive")
        .map_err(|error| db_error("decode import archive", error))?;
    let mut tx = pool
        .begin()
        .await
        .map_err(|error| db_error("begin dry run", error))?;
    sqlx::query(
        "INSERT INTO provisioner_jobs
             (id, organization_id, initiator_id, initiator_kind, initiator_name,
              job_type, provisioner, tags, input, template_source_archive, payload)
         VALUES ($1, $2, $3, 'human', $4, 'template_version_dry_run', $5::provisioner_type,
                 $6, $7, $8, $9)",
    )
    .bind(job_id)
    .bind(template.organization_id)
    .bind(auth.user.id)
    .bind(&auth.user.username)
    .bind(&provisioner)
    .bind(tags.clone())
    .bind(input)
    .bind(archive)
    .bind(payload)
    .execute(&mut *tx)
    .await
    .map_err(|error| db_error("enqueue template dry run", error))?;
    sqlx::query("SELECT pg_notify('provisioner_job_posted', $1)")
        .bind(
            json!({
                "job_id": job_id,
                "organization_id": template.organization_id,
                "provisioner": provisioner,
                "tags": tags,
            })
            .to_string(),
        )
        .execute(&mut *tx)
        .await
        .map_err(|error| db_error("notify template dry run", error))?;
    // The queued job and its audit row (plus the export-queue entry) commit
    // on this one transaction; every refusal above returns before the job or
    // the event exist.
    let mut event = AuditEvent::from_auth(
        &parts,
        &auth,
        AuditAction::Create,
        AuditResource::new(AuditResourceType::TemplateDryRun, job_id.to_string())
            .with_target(format!("{}/{}", template.name, version.name)),
    )
    .with_organization(template.organization_id);
    event.description = String::from("template dry-run plan requested");
    // Names only: parameter values may be sensitive and stay out of audit.
    event.additional_fields = json!({
        "workspace_name": body.workspace_name,
        "variable_names": body.variable_values.keys().collect::<Vec<_>>(),
        "parameter_names": body
            .rich_parameter_values
            .iter()
            .map(|parameter| &parameter.name)
            .collect::<Vec<_>>(),
    });
    crate::users::record_audit_tx(&state.audit, &mut tx, &event).await?;
    tx.commit()
        .await
        .map_err(|error| db_error("commit template dry run", error))?;
    Ok((
        StatusCode::CREATED,
        Json(fetch_dry_run_job(&pool, version.id, job_id).await?),
    ))
}

async fn authorized_dry_run(
    pool: &PgPool,
    auth: &AuthContext,
    version_id: Uuid,
    job_id: Uuid,
    action: Action,
) -> ApiResult<(VersionRecord, workspace_store::TemplateRow, ControlJobView)> {
    auth.require_scope("read")?;
    let (version, template) = version_and_template(pool, version_id).await?;
    let job = fetch_dry_run_job(pool, version.id, job_id).await?;
    authorize_dry_run_workspace(
        pool,
        auth,
        template.organization_id,
        job.initiator_id,
        job.id,
        action,
    )
    .await?;
    Ok((version, template, job))
}

async fn get_dry_run(
    State(state): State<AppState>,
    auth: AuthContext,
    Path((version_id, job_id)): Path<(Uuid, Uuid)>,
) -> ApiResult<Json<ControlJobView>> {
    let pool = state.db.clone().ok_or_else(|| {
        ApiError::from(libredev_common::Error::unavailable(
            "Template dry runs require a database connection.",
        ))
    })?;
    let (_, _, job) = authorized_dry_run(&pool, &auth, version_id, job_id, Action::Read).await?;
    Ok(Json(job))
}

fn check_dry_run_binding(
    version: &VersionRecord,
    template: &workspace_store::TemplateRow,
    expected_template_id: Option<Uuid>,
) -> ApiResult<()> {
    if version.template_id != template.id
        || version.organization_id != template.organization_id
        || expected_template_id.is_some_and(|expected| expected != template.id)
    {
        return Err(not_found());
    }
    Ok(())
}

async fn dry_run_resources(
    State(state): State<AppState>,
    auth: AuthContext,
    Path((version_id, job_id)): Path<(Uuid, Uuid)>,
) -> ApiResult<Json<Vec<libredev_types::resources::Resource>>> {
    dry_run_resources_for_version(&state, &auth, version_id, job_id, None).await
}

async fn nested_dry_run_resources(
    State(state): State<AppState>,
    auth: AuthContext,
    Path((raw_template, raw_version, raw_job)): Path<(String, String, String)>,
) -> ApiResult<Json<Vec<libredev_types::resources::Resource>>> {
    let template_id = Uuid::parse_str(&raw_template).map_err(|_| not_found())?;
    let version_id = Uuid::parse_str(&raw_version).map_err(|_| not_found())?;
    let job_id = Uuid::parse_str(&raw_job).map_err(|_| not_found())?;
    dry_run_resources_for_version(&state, &auth, version_id, job_id, Some(template_id)).await
}

async fn dry_run_resources_for_version(
    state: &AppState,
    auth: &AuthContext,
    version_id: Uuid,
    job_id: Uuid,
    expected_template_id: Option<Uuid>,
) -> ApiResult<Json<Vec<libredev_types::resources::Resource>>> {
    let pool = state.db.clone().ok_or_else(|| {
        ApiError::from(libredev_common::Error::unavailable(
            "Template dry runs require a database connection.",
        ))
    })?;
    let (version, template, job) =
        authorized_dry_run(&pool, auth, version_id, job_id, Action::Read).await?;
    check_dry_run_binding(&version, &template, expected_template_id)?;
    Ok(Json(
        super::resources::load_dry_run_resources(&pool, job.id, template.organization_id).await?,
    ))
}

async fn dry_run_matched_provisioners(
    State(state): State<AppState>,
    auth: AuthContext,
    Path((version_id, job_id)): Path<(Uuid, Uuid)>,
) -> ApiResult<Json<libredev_types::jobs::MatchedProvisioners>> {
    dry_run_matched_provisioners_for_version(&state, &auth, version_id, job_id, None).await
}

async fn nested_dry_run_matched_provisioners(
    State(state): State<AppState>,
    auth: AuthContext,
    Path((raw_template, raw_version, raw_job)): Path<(String, String, String)>,
) -> ApiResult<Json<libredev_types::jobs::MatchedProvisioners>> {
    let template_id = Uuid::parse_str(&raw_template).map_err(|_| not_found())?;
    let version_id = Uuid::parse_str(&raw_version).map_err(|_| not_found())?;
    let job_id = Uuid::parse_str(&raw_job).map_err(|_| not_found())?;
    dry_run_matched_provisioners_for_version(&state, &auth, version_id, job_id, Some(template_id))
        .await
}

async fn dry_run_matched_provisioners_for_version(
    state: &AppState,
    auth: &AuthContext,
    version_id: Uuid,
    job_id: Uuid,
    expected_template_id: Option<Uuid>,
) -> ApiResult<Json<libredev_types::jobs::MatchedProvisioners>> {
    let pool = state.db.clone().ok_or_else(|| {
        ApiError::from(libredev_common::Error::unavailable(
            "Template dry runs require a database connection.",
        ))
    })?;
    let (version, template, job) =
        authorized_dry_run(&pool, auth, version_id, job_id, Action::Read).await?;
    check_dry_run_binding(&version, &template, expected_template_id)?;

    // This diagnostic intentionally does not require the caller to read the
    // daemon inventory. It exposes only aggregate counts for the already
    // authorized dry run, using the job's persisted tags and provisioner kind.
    let job_row = sqlx::query(
        "SELECT provisioner::text AS provisioner, tags FROM provisioner_jobs \
         WHERE id = $1 AND job_type = 'template_version_dry_run' AND organization_id = $2",
    )
    .bind(job.id)
    .bind(template.organization_id)
    .fetch_optional(&pool)
    .await
    .map_err(|error| db_error("fetch dry-run matching tags", error))?
    .ok_or_else(not_found)?;
    let provisioner: String = job_row
        .try_get("provisioner")
        .map_err(|error| db_error("decode dry-run provisioner", error))?;
    let job_tags = crate::provisioners::daemons::tags_from_value(
        &job_row
            .try_get("tags")
            .map_err(|error| db_error("decode dry-run tags", error))?,
    );
    let daemon_rows = sqlx::query(
        "SELECT provisioners::text[] AS kinds, tags, last_seen_at FROM provisioners \
         WHERE organization_id = $1",
    )
    .bind(template.organization_id)
    .fetch_all(&pool)
    .await
    .map_err(|error| db_error("list provisioners for dry-run matching", error))?;

    let now = Utc::now();
    let stale_before = now - libredev_provisionerd::DEFAULT_STALE_INTERVAL;
    let mut matched = libredev_types::jobs::MatchedProvisioners {
        count: 0,
        available: 0,
        most_recently_seen: None,
    };
    for row in daemon_rows {
        let kinds: Vec<String> = row
            .try_get("kinds")
            .map_err(|error| db_error("decode daemon provisioners", error))?;
        if !kinds.iter().any(|kind| kind == &provisioner) {
            continue;
        }
        let daemon_tags = crate::provisioners::daemons::tags_from_value(
            &row.try_get("tags")
                .map_err(|error| db_error("decode daemon tags", error))?,
        );
        if !libredev_provisionerd::tags::tagset_contains(&daemon_tags, &job_tags) {
            continue;
        }
        let last_seen: Option<DateTime<Utc>> = row
            .try_get("last_seen_at")
            .map_err(|error| db_error("decode daemon last seen", error))?;
        let Some(last_seen) = last_seen else {
            continue;
        };
        matched.count = matched.count.saturating_add(1);
        if last_seen > stale_before {
            matched.available = matched.available.saturating_add(1);
        }
        if matched
            .most_recently_seen
            .as_ref()
            .is_none_or(|recent| &last_seen > recent)
        {
            matched.most_recently_seen = Some(last_seen);
        }
    }
    Ok(Json(matched))
}

async fn dry_run_logs(
    State(state): State<AppState>,
    Extension(poll): Extension<LogPollInterval>,
    auth: AuthContext,
    Path((version_id, job_id)): Path<(Uuid, Uuid)>,
    Query(query): Query<crate::builds::LogQuery>,
    headers: HeaderMap,
) -> ApiResult<Response> {
    let pool = state.db.clone().ok_or_else(|| {
        ApiError::from(libredev_common::Error::unavailable(
            "Template dry runs require a database connection.",
        ))
    })?;
    let (_, _, job) = authorized_dry_run(&pool, &auth, version_id, job_id, Action::Read).await?;
    let after = query.cursor(&headers)?;
    if query.follows() {
        Ok(logs_response_after(pool, job.id, poll.0, after))
    } else {
        let logs = build_store::fetch_logs(&pool, job.id, after).await?;
        Ok(Json(logs).into_response())
    }
}

async fn cancel_dry_run(
    State(state): State<AppState>,
    auth: AuthContext,
    Path((version_id, job_id)): Path<(Uuid, Uuid)>,
) -> ApiResult<Json<ControlJobView>> {
    let pool = state.db.clone().ok_or_else(|| {
        ApiError::from(libredev_common::Error::unavailable(
            "Template dry runs require a database connection.",
        ))
    })?;
    // Cancelling one's own dry run follows the build-cancellation
    // convention (`workspace:update` scope plus the workspace owner floor):
    // the member who starts a preview holds workspace-create, not template
    // manage. Template managers may cancel foreign dry runs, but only with
    // the template update permission on top.
    auth.require_scope("workspace:update")?;
    let (version, template) = version_and_template(&pool, version_id).await?;
    let job = fetch_dry_run_job(&pool, version.id, job_id).await?;
    if job.initiator_id != auth.user.id {
        auth.require_scope(SCOPE_TEMPLATE_MANAGE)?;
        authorize_template(&pool, &auth, &template, Action::Update).await?;
    }
    authorize_dry_run_workspace(
        &pool,
        &auth,
        template.organization_id,
        job.initiator_id,
        job.id,
        Action::Update,
    )
    .await?;
    let status = job.status.to_string();
    cancel_job_guard(&status, job.completed_at, job.canceled_at)?;
    cancel_provisioner_job(&pool, job.id).await?;
    Ok(Json(fetch_dry_run_job(&pool, version.id, job.id).await?))
}
