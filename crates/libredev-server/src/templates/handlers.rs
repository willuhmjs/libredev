//! HTTP surface for `/api/v1/files` and `/api/v1/templates*`.

use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;

use axum::body::Body;
use axum::extract::{DefaultBodyLimit, Multipart, Path, Query, State};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Extension, Json, Router};
use bytes::Bytes;
use libredev_types::apps::AppSharingLevel;
use serde::{Deserialize, Serialize};
use serde_json::json;
use uuid::Uuid;

use crate::audit::{AuditAction, AuditEvent, AuditResource, AuditResourceType};
use crate::authn::middleware::AuthContext;
use crate::authn::store::{Role, SCOPE_FILE_CREATE};
use crate::authorization::{Acl, Action, Authz, Grant, Level, Resource, evaluate, resources};
use crate::{ApiError, ApiResult, AppState};

use super::archive::{MAX_UPLOAD_BYTES, MULTIPART_FIELD, ValidatedArchive, validate_archive};
use super::examples;
use super::store::{
    ActivateOutcome, Actor, ClassicVariable, FileRecord, NewTemplate, NewVersion, OrgRecord,
    SqlTemplateStore, TemplateRecord, TemplateStoreHandle, VersionRecord,
    validate_new_template_durations,
};

/// Token scope every template write requires (the central
/// `authn::store::SCOPE_TEMPLATE_MANAGE` catalog name).
pub(crate) const SCOPE_TEMPLATE_MANAGE: &str = crate::authn::store::SCOPE_TEMPLATE_MANAGE;

/// Provisioner kinds the shipped `provisioner_type` enum accepts.
const PROVISIONERS: &[&str] = &["echo", "terraform"];

/// Mount the template/file routes. Paths are relative to `/api/v1`;
/// `router::api_router_with_auth` merges this before the auth-service
/// extension layer.
pub fn templates_routes() -> Router<AppState> {
    Router::new()
        .route(
            "/files",
            post(upload_file).layer(DefaultBodyLimit::max(MAX_UPLOAD_BYTES)),
        )
        .route("/files/{file_id}", get(download_file))
        .route("/templates", get(list_templates).post(create_template))
        .route("/templates/{template_id}", get(get_template))
        .route(
            "/templates/{template_id}/versions",
            get(list_versions).post(create_version),
        )
        .route(
            "/templates/{template_id}/versions/{version_id}",
            get(get_version),
        )
        .route(
            "/templates/{template_id}/versions/{version_id}/variables",
            get(get_version_variables),
        )
        .route(
            "/templates/{template_id}/versions/{version_id}/parameters",
            get(get_version_parameters),
        )
        .route(
            "/templates/{template_id}/versions/{version_id}/source",
            get(get_version_source),
        )
        .route("/versions/{version_id}", get(get_version_by_id))
        .route(
            "/templates/{template_id}/versions/active",
            put(activate_version),
        )
        .route("/templates/examples", get(list_examples))
        .route("/templates/examples/{example_id}", get(get_example))
        .route(
            "/templates/examples/{example_id}/archive",
            get(get_example_archive),
        )
        .merge(super::builder::routes())
        .merge(super::control::routes())
        .merge(super::lifecycle::routes())
        .merge(super::parameters::routes())
        .merge(super::sharing::routes())
}

// ---------------------------------------------------------------------------
// Shared plumbing
// ---------------------------------------------------------------------------

fn validation(detail: impl Into<String>) -> ApiError {
    let detail: String = detail.into();
    ApiError::from(libredev_common::Error::validation("Invalid request.").with_detail(detail))
}

pub(crate) fn validation_field(field: &str, detail: impl Into<String>) -> ApiError {
    ApiError::from(
        libredev_common::Error::validation("Invalid request.").with_validation(field, detail),
    )
}

fn not_found() -> ApiError {
    ApiError::from(libredev_common::Error::not_found())
}

fn forbidden(message: impl Into<String>) -> ApiError {
    ApiError::from(libredev_common::Error::forbidden(message))
}

fn conflict(message: impl Into<String>) -> ApiError {
    ApiError::from(libredev_common::Error::conflict(message))
}

/// Resolve the store handle: an injected extension (unit tests) or a store
/// over the shared pool. Without either, the domain honestly reports 503.
#[allow(clippy::unused_async)] // uniform async seam for injected and pooled stores
pub(crate) async fn resolve_store(
    state: &AppState,
    extension: Option<Extension<TemplateStoreHandle>>,
) -> ApiResult<TemplateStoreHandle> {
    if let Some(Extension(store)) = extension {
        return Ok(store);
    }
    if let Some(pool) = &state.db {
        return Ok(Arc::new(SqlTemplateStore::new(pool.clone())));
    }
    Err(ApiError::from(libredev_common::Error::unavailable(
        "Templates are not available without a database connection.",
    )))
}

fn actor(auth: &AuthContext) -> Actor {
    Actor {
        id: auth.user.id,
        username: auth.user.username.clone(),
        email: auth.user.email.clone(),
    }
}

fn site_admin(auth: &AuthContext) -> bool {
    auth.user.role == Role::Owner
}

/// Parse a path id; a non-UUID segment is indistinguishable from a missing
/// resource (spec 17 hides existence).
fn parse_path_id(raw: &str) -> Result<Uuid, ApiError> {
    Uuid::parse_str(raw).map_err(|_| not_found())
}

/// Load a template and enforce read visibility (existence-hiding).
pub(crate) async fn visible_template(
    store: &TemplateStoreHandle,
    auth: &AuthContext,
    template_id: Uuid,
) -> ApiResult<TemplateRecord> {
    let template = store.template(template_id).await?.ok_or_else(not_found)?;
    if (site_admin(auth)
        || store
            .is_member(auth.user.id, template.organization_id)
            .await?)
        && template_read_allowed(auth, &template)
    {
        return Ok(template);
    }
    Err(not_found())
}

const FILE_RESOURCE: &str = "file";

fn file_resource(file: &FileRecord) -> Resource {
    Resource::new(FILE_RESOURCE)
        .with_id(file.id)
        .with_owner(file.created_by)
}

fn template_resource(template: &TemplateRecord) -> Resource {
    Resource::new(resources::TEMPLATE)
        .with_id(template.id)
        .with_owner(template.created_by)
        .in_org(template.organization_id)
        .with_acl(Acl::from_columns(&template.user_acl, &template.group_acl))
}

/// Apply the credential's resource allow-list to the existing template read
/// visibility rule. Unrestricted credentials retain the current membership and
/// site-owner behavior; restricted credentials cannot reveal another template.
fn template_read_allowed(auth: &AuthContext, template: &TemplateRecord) -> bool {
    auth.authorization_scope()
        .is_none_or(|scope| scope.permits(resources::TEMPLATE, Action::Read, Some(template.id)))
}

/// Authorize a file without reading its bytes. A file is visible to its
/// creator (through the same owner floor used for other owned resources), or
/// to anyone with update access to a live template version using it. The
/// fallback is deliberately per template, not per organization: membership
/// alone must not turn somebody else's source archive into an import input.
/// Every denial is `404` so file and template existence stay hidden.
async fn authorize_file_access(
    state: &AppState,
    store: &TemplateStoreHandle,
    auth: &AuthContext,
    file: &FileRecord,
    templates: &[TemplateRecord],
) -> ApiResult<()> {
    let mut resolved = Authz::from_state(state)
        .resolve_user(auth.user.id, auth.user.role == Role::Owner)
        .await
        .map_err(|error| error.into_api_error())?;
    // In-memory stores have no role tables. Supply their seeded memberships
    // so direct user ACLs and the creator floor behave like the SQL path.
    if state.db.is_none() {
        resolved.actor.memberships = store.member_organizations(auth.user.id).await?;
    }
    resolved.actor.scope = auth.authorization_scope();
    resolved
        .grants
        .push(Grant::allow(Level::User, FILE_RESOURCE, "*", None));
    resolved
        .grants
        .push(Grant::allow(Level::User, resources::TEMPLATE, "*", None));

    if evaluate(
        &resolved.actor,
        &resolved.grants,
        Action::Read,
        &file_resource(file),
    )
    .is_allow()
    {
        return Ok(());
    }
    for template in templates {
        if evaluate(
            &resolved.actor,
            &resolved.grants,
            Action::Update,
            &template_resource(template),
        )
        .is_allow()
        {
            return Ok(());
        }
    }
    Err(not_found())
}

/// Scope + RBAC gate for `POST /files`, run before any multipart body is
/// parsed or persisted: unauthorized credentials must never reach storage
/// (an upload persists up to `MAX_UPLOAD_BYTES` of attacker-chosen bytes).
///
/// Deliberate creation-time rule: a credential carrying a resource
/// allow-list (`resource:<uuid>` entries) is always denied — a brand-new
/// file id can never pre-exist in that allow-list, and the engine's id-less
/// creation question only passes for allow-list-free scopes anyway. Fail
/// closed here rather than leaning on the intersection.
///
/// Scope-wise `template:manage` is accepted as the documented upload alias
/// alongside `file:create`: CLI/builder publishers upload template archives
/// with the manage scope they already hold, and template content-write
/// authority subsumes uploads. The coarse name checks above ARE the scope
/// authority for this id-less creator-floor check (service accounts carry
/// scope names too, so they need `file:create` or `libredev:all`): the
/// engine check below only proves role authority plus the creator floor.
/// It deliberately runs without the token-scope intersection — the scope
/// pair for the `template:manage` alias covers `template`, not `file`, and
/// the alias is this gate's documented product decision (shared-core
/// scope-audit note: since the centralized intersection, `allow`-side
/// evaluation here would silently veto the alias).
async fn require_file_create(state: &AppState, auth: &AuthContext) -> ApiResult<()> {
    if auth.require_scope(SCOPE_FILE_CREATE).is_err() {
        auth.require_scope(SCOPE_TEMPLATE_MANAGE)?;
    }
    if !auth.token.allowed_resources().is_empty() {
        return Err(forbidden(
            "A resource-restricted token cannot create files.",
        ));
    }
    let mut resolved = Authz::from_state(state)
        .resolve_user(auth.user.id, auth.user.role == Role::Owner)
        .await
        .map_err(|error| error.into_api_error())?;
    // Creator floor, mirroring `authorize_file_access`: every user may
    // create `file` rows they own. See the doc comment for why the token
    // scope is not intersected into this id-less creation check.
    resolved
        .grants
        .push(Grant::allow(Level::User, FILE_RESOURCE, "*", None));
    if evaluate(
        &resolved.actor,
        &resolved.grants,
        Action::Create,
        &Resource::new(FILE_RESOURCE).with_owner(auth.user.id),
    )
    .is_allow()
    {
        return Ok(());
    }
    Err(forbidden("You do not have permission to upload files."))
}

/// Scope + organization-membership gate for every template write. Site
/// owners bypass membership (spec 17 roles).
async fn require_write(
    store: &TemplateStoreHandle,
    auth: &AuthContext,
    organization_id: Uuid,
) -> ApiResult<()> {
    auth.require_scope(SCOPE_TEMPLATE_MANAGE)?;
    if site_admin(auth) || store.is_member(auth.user.id, organization_id).await? {
        return Ok(());
    }
    Err(forbidden(
        "You do not belong to this template's organization.",
    ))
}

/// Names: lowercase alphanumerics with inner `-`/`_`, bounded length.
fn is_valid_resource_name(name: &str) -> bool {
    is_name_shape(name, false)
}

/// Version names additionally allow uppercase and `.` (tags like `v1.2.0`).
fn is_valid_version_name(name: &str) -> bool {
    is_name_shape(name, true)
}

fn is_name_shape(name: &str, permissive: bool) -> bool {
    let allowed = |byte: u8| match byte {
        b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' => true,
        b'A'..=b'Z' | b'.' if permissive => true,
        _ => false,
    };
    !name.is_empty()
        && name.len() <= 64
        && name.bytes().all(allowed)
        && name.as_bytes()[0].is_ascii_alphanumeric()
        && name.as_bytes()[name.len() - 1].is_ascii_alphanumeric()
}

pub(crate) fn parse_json<T: serde::de::DeserializeOwned>(bytes: Bytes) -> ApiResult<T> {
    serde_json::from_slice(&bytes).map_err(|error| validation(error.to_string()))
}

// ---------------------------------------------------------------------------
// Files
// ---------------------------------------------------------------------------

/// `POST /api/v1/files`: multipart upload into the content-addressed store.
/// Duplicate bytes return the stored row with 200 instead of creating one.
///
/// # Errors
///
/// 403 when the credential lacks the upload scope (see
/// [`require_file_create`], enforced before the body is parsed);
/// 400 without the `file` field or with an empty body; 401 from the auth
/// extractor; 413 over the body limit; 500 on store failure.
async fn upload_file(
    State(state): State<AppState>,
    auth: AuthContext,
    extension: Option<Extension<TemplateStoreHandle>>,
    upload: Option<Multipart>,
) -> ApiResult<Response> {
    require_file_create(&state, &auth).await?;
    let store = resolve_store(&state, extension).await?;
    let mut multipart = upload.ok_or_else(|| {
        validation_field(
            "file",
            "expected a multipart/form-data request with a `file` field",
        )
    })?;
    let mut upload: Option<(String, Vec<u8>)> = None;
    while let Some(field) = multipart
        .next_field()
        .await
        .map_err(|error| validation(format!("multipart parse failed: {error}")))?
    {
        if field.name() == Some(MULTIPART_FIELD) {
            let mimetype = field
                .content_type()
                .unwrap_or("application/octet-stream")
                .to_owned();
            let data = field
                .bytes()
                .await
                .map_err(|error| validation(format!("multipart read failed: {error}")))?;
            upload = Some((mimetype, data.to_vec()));
        }
    }
    let (mimetype, data) = upload.ok_or_else(|| {
        validation_field(
            "file",
            format!("multipart field `{MULTIPART_FIELD}` is required"),
        )
    })?;
    if data.is_empty() {
        return Err(validation_field("file", "upload must not be empty"));
    }

    let record = store.put_file(auth.user.id, &mimetype, &data).await?;
    let status = if record.inserted {
        StatusCode::CREATED
    } else {
        StatusCode::OK
    };
    Ok((
        status,
        Json(json!({ "id": record.id, "hash": record.hash })),
    )
        .into_response())
}

#[derive(Debug, Deserialize)]
struct DownloadFileQuery {
    #[serde(default)]
    format: Option<String>,
}

/// `GET /api/v1/files/{file_id}` returns the original uploaded bytes, not a
/// reconstructed archive. The metadata authorization check happens before the
/// byte load, just as it does for version creation and stored-source reads.
async fn download_file(
    State(state): State<AppState>,
    auth: AuthContext,
    extension: Option<Extension<TemplateStoreHandle>>,
    Path(raw_id): Path<String>,
    Query(query): Query<DownloadFileQuery>,
) -> ApiResult<Response> {
    if query
        .format
        .as_deref()
        .is_some_and(|format| !format.is_empty())
    {
        return Err(validation("Unsupported conversion format."));
    }
    auth.require_scope("read")?;
    let store = resolve_store(&state, extension).await?;
    let file_id = parse_path_id(&raw_id)?;
    let (file, templates) = store.file_access(file_id).await?.ok_or_else(not_found)?;
    authorize_file_access(&state, &store, &auth, &file, &templates).await?;
    let (_, data) = store.file_with_data(file_id).await?.ok_or_else(not_found)?;

    let response = Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, file.mimetype.as_str())
        .header(
            header::CONTENT_DISPOSITION,
            format!("attachment; filename=\"{file_id}.tar\""),
        )
        .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
        .body(Body::from(data));
    response.map_err(|error| {
        ApiError::from(
            libredev_common::Error::internal("The stored file response is invalid.")
                .with_detail(error.to_string()),
        )
    })
}

// ---------------------------------------------------------------------------
// Templates
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct TemplateListQuery {
    organization: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateTemplateBody {
    name: String,
    #[serde(default)]
    organization_name: Option<String>,
    #[serde(default)]
    display_name: Option<String>,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    icon: Option<String>,
    /// Default autostop TTL in milliseconds (0 = disabled; maximum 100 years).
    #[serde(default)]
    default_ttl_ms: Option<i64>,
    /// Autostop-reminder lead in milliseconds (0 = no reminder; maximum 100
    /// years). Same
    /// optional-on-the-wire rollout as `default_ttl_ms`.
    #[serde(default)]
    autostop_warn_ms: Option<i64>,
    /// Failed-build cleanup grace in milliseconds (0 = never clean up failed
    /// builds). Omitted keeps the schema default (0); negative is refused.
    #[serde(default)]
    failure_ttl_ms: Option<i64>,
    /// Inactivity window before dormancy in milliseconds (0 = never dormant).
    #[serde(default)]
    dormant_after_ms: Option<i64>,
    /// Delay after dormancy before auto-deletion in milliseconds
    /// (0 = never auto-delete).
    #[serde(default)]
    auto_delete_when_dormant_ms: Option<i64>,
    /// Activity-bump window in milliseconds (0 = pings never extend the
    /// autostop deadline). Omitted keeps the schema default (one hour).
    #[serde(default)]
    activity_bump_ms: Option<i64>,
    /// Whether workspace users may cancel running jobs. Omitted keeps the
    /// schema default (true). False permits an override ONLY for the deployment
    /// owner role after the normal authorization ceiling, never for workspace
    /// ownership alone; pending-job cancellation remains exempt.
    #[serde(default)]
    allow_user_cancel_jobs: Option<bool>,
    /// Whether this template's workspaces refuse non-browser connections
    /// (raw SSH tunnel, TCP port forward, non-session terminal tickets,
    /// desktop SSH transports). Omitted keeps the schema default (false:
    /// every connection path stays available, subject to RBAC). The
    /// deployment-wide `browser_only` configuration stacks on top either
    /// way; browser dashboard traffic is never refused by this flag.
    #[serde(default)]
    browser_only: Option<bool>,
    #[serde(default)]
    provisioner: Option<String>,
    #[serde(default, alias = "max_port_sharing_level")]
    max_port_share_level: Option<AppSharingLevel>,
}

#[derive(Debug, Serialize)]
struct TemplateListBody {
    items: Vec<TemplateRecord>,
    total: usize,
}

async fn list_templates(
    State(state): State<AppState>,
    auth: AuthContext,
    extension: Option<Extension<TemplateStoreHandle>>,
    Query(query): Query<TemplateListQuery>,
) -> ApiResult<Json<TemplateListBody>> {
    let store = resolve_store(&state, extension).await?;
    let admin = site_admin(&auth);
    let organization_ids = match query.organization.as_deref() {
        Some(raw) => {
            let organization = store.organization(raw).await?.ok_or_else(not_found)?;
            if !admin && !store.is_member(auth.user.id, organization.id).await? {
                return Err(not_found());
            }
            vec![organization.id]
        }
        None if admin => Vec::new(),
        None => store.member_organizations(auth.user.id).await?,
    };
    let items = store
        .list_templates(admin, &organization_ids)
        .await?
        .into_iter()
        .filter(|template| template_read_allowed(&auth, template))
        .collect::<Vec<_>>();
    let total = items.len();
    Ok(Json(TemplateListBody { items, total }))
}

async fn get_template(
    State(state): State<AppState>,
    auth: AuthContext,
    extension: Option<Extension<TemplateStoreHandle>>,
    Path(raw_id): Path<String>,
) -> ApiResult<Json<TemplateRecord>> {
    let store = resolve_store(&state, extension).await?;
    let template = visible_template(&store, &auth, parse_path_id(&raw_id)?).await?;
    Ok(Json(template))
}

async fn create_template(
    State(state): State<AppState>,
    auth: AuthContext,
    parts: axum::http::request::Parts,
    extension: Option<Extension<TemplateStoreHandle>>,
    body: Bytes,
) -> ApiResult<(StatusCode, Json<TemplateRecord>)> {
    let store = resolve_store(&state, extension).await?;
    let body: CreateTemplateBody = parse_json(body)?;
    if !is_valid_resource_name(&body.name) {
        return Err(validation_field(
            "name",
            "expected 1-64 characters from [a-z0-9_-], starting and ending alphanumeric",
        ));
    }
    if body.max_port_share_level == Some(AppSharingLevel::Unknown) {
        return Err(validation_field(
            "max_port_share_level",
            "expected owner, organization, authenticated, or public",
        ));
    }
    if body.default_ttl_ms.is_some_and(|ttl| ttl < 0) {
        return Err(validation_field("default_ttl_ms", "must not be negative"));
    }
    if body.autostop_warn_ms.is_some_and(|lead| lead < 0) {
        return Err(validation_field("autostop_warn_ms", "must not be negative"));
    }
    // Lifecycle-policy timing keys: an absent key keeps the schema default,
    // a present key must be non-negative, and zero is the explicit disabled
    // value — never a fallback to the default.
    for (field, value) in [
        ("failure_ttl_ms", body.failure_ttl_ms),
        ("dormant_after_ms", body.dormant_after_ms),
        ("auto_delete_when_dormant_ms", body.auto_delete_when_dormant_ms),
        ("activity_bump_ms", body.activity_bump_ms),
    ] {
        if value.is_some_and(|ms| ms < 0) {
            return Err(validation_field(field, "must not be negative"));
        }
    }
    let provisioner = body.provisioner.as_deref().unwrap_or("terraform");
    if !PROVISIONERS.contains(&provisioner) {
        return Err(validation_field(
            "provisioner",
            format!("expected one of {}", PROVISIONERS.join(", ")),
        ));
    }
    let organization = match body.organization_name.as_deref() {
        Some(raw) => store.organization(raw).await?.ok_or_else(not_found)?,
        None => store.default_organization().await?.ok_or_else(|| {
            validation_field(
                "organization_name",
                "the organization does not exist and no default is configured",
            )
        })?,
    };
    require_write(&store, &auth, organization.id).await?;
    let input = NewTemplate {
        name: body.name,
        display_name: body.display_name.unwrap_or_default(),
        description: body.description.unwrap_or_default(),
        icon: body.icon.unwrap_or_default(),
        provisioner: provisioner.to_owned(),
        default_ttl_ms: body.default_ttl_ms,
        autostop_warn_ms: body.autostop_warn_ms,
        failure_ttl_ms: body.failure_ttl_ms,
        dormant_after_ms: body.dormant_after_ms,
        auto_delete_when_dormant_ms: body.auto_delete_when_dormant_ms,
        activity_bump_ms: body.activity_bump_ms,
        allow_user_cancel_jobs: body.allow_user_cancel_jobs,
        browser_only: body.browser_only,
        max_port_share_level: body.max_port_share_level,
    };
    validate_new_template_durations(&input)?;
    // Durable stores commit the new template row and its creation audit row
    // (plus the export-queue entry) on one transaction; every refusal —
    // validation, membership, duplicate name — returns before either write.
    let template = if let Some(db) = store.conn() {
        let mut tx = db.begin().await.map_err(tx_error)?;
        let created = store
            .create_template_tx(&mut tx, &actor(&auth), organization.id, &input)
            .await?;
        crate::users::record_audit_tx(
            &state.audit,
            &mut tx,
            &created_template_event(&parts, &auth, &created),
        )
        .await?;
        tx.commit().await.map_err(tx_error)?;
        created
    } else {
        let created = store
            .create_template(&actor(&auth), organization.id, &input)
            .await?;
        crate::users::record_audit(
            &state.audit,
            &created_template_event(&parts, &auth, &created),
        )
        .await?;
        created
    };
    Ok((StatusCode::CREATED, Json(template)))
}

/// Map a sqlx transaction lifecycle failure onto the internal envelope.
fn tx_error(error: sqlx::Error) -> ApiError {
    ApiError::from(libredev_common::Error::internal(format!(
        "template transaction failed: {error}"
    )))
}

fn created_template_event(
    parts: &axum::http::request::Parts,
    auth: &AuthContext,
    template: &TemplateRecord,
) -> AuditEvent {
    let event = AuditEvent::from_auth(
        parts,
        auth,
        AuditAction::Create,
        AuditResource::new(AuditResourceType::Template, template.id.to_string())
            .with_target(template.name.clone()),
    )
    .with_organization(template.organization_id)
    .with_optional_diff(None, Some(&super::lifecycle::snapshot(template)));
    super::lifecycle::with_template_ttl_diff(event, None, template)
}

fn created_version_event(
    parts: &axum::http::request::Parts,
    auth: &AuthContext,
    template: &TemplateRecord,
    version: &VersionRecord,
) -> AuditEvent {
    AuditEvent::from_auth(
        parts,
        auth,
        AuditAction::Create,
        AuditResource::new(AuditResourceType::TemplateVersion, version.id.to_string())
            .with_target(format!("{}/{}", template.name, version.name)),
    )
    .with_organization(template.organization_id)
    .with_optional_diff(None, Some(&super::lifecycle::version_snapshot(version)))
}

fn activated_event(
    parts: &axum::http::request::Parts,
    auth: &AuthContext,
    before: &TemplateRecord,
    after: &TemplateRecord,
) -> AuditEvent {
    // `active_version_id` is a tracked template snapshot field, so the
    // pointer flip lands in the diff through the ordinary snapshot path.
    AuditEvent::from_auth(
        parts,
        auth,
        AuditAction::Write,
        AuditResource::new(AuditResourceType::Template, after.id.to_string())
            .with_target(after.name.clone()),
    )
    .with_organization(after.organization_id)
    .with_optional_diff(
        Some(&super::lifecycle::snapshot(before)),
        Some(&super::lifecycle::snapshot(after)),
    )
}

// ---------------------------------------------------------------------------
// Versions
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateVersionBody {
    #[serde(default)]
    file_id: Option<String>,
    #[serde(default)]
    example_id: Option<String>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    message: Option<String>,
    /// Classic Terraform variable values. `parameter_values` remains an
    /// alias for compatibility with the original control-plane client; rich
    /// parameters use the separate version-parameter/build APIs.
    #[serde(default, alias = "parameter_values")]
    variable_values: Option<BTreeMap<String, String>>,
    /// Copy explicit classic values from this same-template version before
    /// applying `variable_values`. This keeps sensitive values server-side
    /// when a settings form leaves their replacement blank.
    #[serde(default)]
    inherit_variables_from_version_id: Option<String>,
    /// Provisioner routing tags for the import job. Omitted inherits the
    /// template's active-version import job tags (organization default when
    /// there is no active version); an explicit map — including an empty
    /// one — overrides inheritance. The reserved `scope`/`owner` pair is
    /// re-pinned to the authenticated submitter and a foreign submitted
    /// owner is refused, so the claim domain of the queued job is always
    /// the server's, never the caller's claim.
    #[serde(default)]
    provisioner_tags: Option<BTreeMap<String, String>>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ActivateBody {
    version_id: String,
}

#[derive(Debug, Serialize)]
struct VersionListBody {
    items: Vec<VersionRecord>,
    total: usize,
}

async fn list_versions(
    State(state): State<AppState>,
    auth: AuthContext,
    extension: Option<Extension<TemplateStoreHandle>>,
    Path(raw_id): Path<String>,
) -> ApiResult<Json<VersionListBody>> {
    let store = resolve_store(&state, extension).await?;
    let template = visible_template(&store, &auth, parse_path_id(&raw_id)?).await?;
    let items = store.list_versions(template.id).await?;
    let total = items.len();
    Ok(Json(VersionListBody { items, total }))
}

async fn get_version(
    State(state): State<AppState>,
    auth: AuthContext,
    extension: Option<Extension<TemplateStoreHandle>>,
    Path((raw_template, raw_version)): Path<(String, String)>,
) -> ApiResult<Json<VersionRecord>> {
    let store = resolve_store(&state, extension).await?;
    let template = visible_template(&store, &auth, parse_path_id(&raw_template)?).await?;
    let version = store
        .version(template.id, parse_path_id(&raw_version)?)
        .await?
        .ok_or_else(not_found)?;
    Ok(Json(version))
}

async fn managed_version(
    store: &TemplateStoreHandle,
    auth: &AuthContext,
    raw_template: &str,
    raw_version: &str,
) -> ApiResult<(TemplateRecord, VersionRecord)> {
    let template = visible_template(store, auth, parse_path_id(raw_template)?).await?;
    // Source and classic values can contain sensitive material. Reading them
    // for editing is a manage operation, not merely template visibility.
    require_write(store, auth, template.organization_id).await?;
    let version = store
        .version(template.id, parse_path_id(raw_version)?)
        .await?
        .ok_or_else(not_found)?;
    Ok((template, version))
}

#[derive(Debug, Serialize)]
struct VariableResponse {
    name: String,
    description: String,
    #[serde(rename = "type")]
    variable_type: String,
    value: String,
    default_value: String,
    required: bool,
    sensitive: bool,
    /// Whether an effective value exists, without disclosing a sensitive one.
    has_value: bool,
}

fn variable_response(variable: ClassicVariable) -> VariableResponse {
    const REDACTED: &str = "*redacted*";
    let has_value = !variable.value.is_empty();
    let sensitive = variable.sensitive;
    VariableResponse {
        name: variable.name,
        description: variable.description,
        variable_type: variable.variable_type,
        value: if sensitive { REDACTED } else { &variable.value }.to_owned(),
        default_value: if sensitive {
            REDACTED
        } else {
            &variable.default_value
        }
        .to_owned(),
        required: variable.required,
        sensitive,
        has_value,
    }
}

/// Read classic variables from the existing import-job schema exchange.
/// Rich parameters intentionally do not appear here: their JSON Schemas live
/// in `template_version_parameters`, and their effective values are build
/// inputs rather than template settings.
async fn get_version_variables(
    State(state): State<AppState>,
    auth: AuthContext,
    extension: Option<Extension<TemplateStoreHandle>>,
    Path((raw_template, raw_version)): Path<(String, String)>,
) -> ApiResult<Json<Vec<VariableResponse>>> {
    let store = resolve_store(&state, extension).await?;
    let (_, version) = managed_version(&store, &auth, &raw_template, &raw_version).await?;
    if !matches!(
        version.job_status.as_str(),
        "succeeded" | "failed" | "canceled"
    ) {
        return Err(conflict("The template version import has not finished."));
    }
    let variables = store
        .version_variables(version.id)
        .await?
        .ok_or_else(not_found)?
        .variables
        .into_iter()
        .map(variable_response)
        .collect();
    Ok(Json(variables))
}

#[derive(Debug, Serialize)]
struct VersionParameterResponse {
    name: String,
    schema: serde_json::Value,
}

/// Read a version's rich parameter schema (spec 04): each `libredev_parameter`
/// as `{ name, schema }` — the JSON Schema document with its `x-libredev`
/// decorations — in display order. Creation forms prompt from this surface;
/// schema documents are template declarations, not secrets, so template
/// visibility suffices (deliberately not the manage gate classic variable
/// values get). `default` is stripped from sensitive parameters so a declared
/// secret default never reaches an unauthenticated-by-write payload.
async fn get_version_parameters(
    State(state): State<AppState>,
    auth: AuthContext,
    extension: Option<Extension<TemplateStoreHandle>>,
    Path((raw_template, raw_version)): Path<(String, String)>,
) -> ApiResult<Json<Vec<VersionParameterResponse>>> {
    let store = resolve_store(&state, extension).await?;
    let template = visible_template(&store, &auth, parse_path_id(&raw_template)?).await?;
    let version = store
        .version(template.id, parse_path_id(&raw_version)?)
        .await?
        .ok_or_else(not_found)?;
    let pool = state.db.clone().ok_or_else(|| {
        ApiError::from(libredev_common::Error::unavailable(
            "Parameter schemas require a database connection.",
        ))
    })?;
    // Rows first, cached import-plan projection as fallback (older imports
    // persisted no schema rows), then the HCL `styling` conditional
    // extension, then secret-default redaction.
    let mut executor = super::parameters::PgConnectionLike::Pool(&pool);
    let mut rows = super::parameters::evaluated_schemas_for_version(&mut executor, version.id)
        .await
        .map_err(|error| {
            libredev_common::Error::from_source("load rich parameter schema", Box::new(error))
        })?;
    super::parameters::redact_sensitive_defaults(&mut rows);
    let parameters = rows
        .into_iter()
        .map(|(name, schema)| VersionParameterResponse { name, schema })
        .collect();
    Ok(Json(parameters))
}

#[derive(Debug, Serialize)]
struct SourceFileResponse {
    path: String,
    content: String,
}

#[derive(Debug, Serialize)]
struct SourceResponse {
    version_id: Uuid,
    source_file_id: Uuid,
    files: Vec<SourceFileResponse>,
}

/// Read the validated, retained files from a version's content-addressed
/// source archive. Publishing edits still goes through upload + import; this
/// endpoint never mutates the immutable version.
async fn get_version_source(
    State(state): State<AppState>,
    auth: AuthContext,
    extension: Option<Extension<TemplateStoreHandle>>,
    Path((raw_template, raw_version)): Path<(String, String)>,
) -> ApiResult<Json<SourceResponse>> {
    let store = resolve_store(&state, extension).await?;
    let template_id = parse_path_id(&raw_template)?;
    let version = store
        .version_by_id(parse_path_id(&raw_version)?)
        .await?
        .ok_or_else(not_found)?;
    if version.template_id != template_id {
        return Err(not_found());
    }
    let source_file_id = version.source_file_id.ok_or_else(not_found)?;
    // Authorize the source before managed_version can turn a readable but
    // uneditable template into a 403. A non-creator without update access to
    // any template using this file therefore gets the same 404 as an unknown
    // file, and no archive bytes are loaded.
    let (file, templates) = store
        .file_access(source_file_id)
        .await?
        .ok_or_else(not_found)?;
    authorize_file_access(&state, &store, &auth, &file, &templates).await?;
    let (_, version) = managed_version(&store, &auth, &raw_template, &raw_version).await?;
    let archive = store
        .version_source_archive(version.id)
        .await?
        .ok_or_else(not_found)?;
    let validated = validate_archive(&archive)
        .map_err(|error| conflict(format!("The stored source archive is invalid: {error}")))?;
    let mut source_paths = HashSet::new();
    let files = validated
        .files
        .into_iter()
        .map(|file| {
            if !source_paths.insert(file.path.clone()) {
                return Err(conflict(format!(
                    "Source archive contains duplicate path `{}`; upload a normalized replacement archive instead.",
                    file.path
                )));
            }
            let content = String::from_utf8(file.data).map_err(|_| {
                conflict(format!(
                    "Source file `{}` is not UTF-8 text; upload a replacement archive instead.",
                    file.path
                ))
            })?;
            Ok(SourceFileResponse {
                path: file.path,
                content,
            })
        })
        .collect::<ApiResult<Vec<_>>>()?;
    Ok(Json(SourceResponse {
        version_id: version.id,
        source_file_id,
        files,
    }))
}

/// Flat canonical read of one version (spec 02: `/versions/{id}` is the
/// resource; the nested path stays the listing tree). A version is visible
/// exactly when its template is, so unknown, foreign, and non-UUID ids all
/// keep the nested GET's 404 posture.
async fn get_version_by_id(
    State(state): State<AppState>,
    auth: AuthContext,
    extension: Option<Extension<TemplateStoreHandle>>,
    Path(raw_version): Path<String>,
) -> ApiResult<Json<VersionRecord>> {
    let store = resolve_store(&state, extension).await?;
    let version = store
        .version_by_id(parse_path_id(&raw_version)?)
        .await?
        .ok_or_else(not_found)?;
    visible_template(&store, &auth, version.template_id).await?;
    Ok(Json(version))
}

async fn create_version(
    State(state): State<AppState>,
    auth: AuthContext,
    parts: axum::http::request::Parts,
    extension: Option<Extension<TemplateStoreHandle>>,
    Path(raw_id): Path<String>,
    body: Bytes,
) -> ApiResult<(StatusCode, Json<VersionRecord>)> {
    let store = resolve_store(&state, extension).await?;
    let template = visible_template(&store, &auth, parse_path_id(&raw_id)?).await?;
    require_write(&store, &auth, template.organization_id).await?;
    let body: CreateVersionBody = parse_json(body)?;
    if body.file_id.is_some() == body.example_id.is_some() {
        return Err(validation_field(
            "file_id",
            "exactly one of `file_id` or `example_id` is required",
        ));
    }
    if let Some(name) = &body.name
        && !is_valid_version_name(name)
    {
        return Err(validation_field(
            "name",
            "expected 1-64 characters from [a-zA-Z0-9._-], starting and ending alphanumeric",
        ));
    }
    // Tag intake runs before any file/example resolution: a refused tag
    // document (spoofed reserved owner, invalid scope) must not persist the
    // example-push file row or load archive bytes either.
    let submitted_tags = body
        .provisioner_tags
        .as_ref()
        .map(|submitted| super::job_tags::normalize_submitted_tags(submitted, auth.user.id))
        .transpose()?;

    // Source bytes come either from an uploaded `files` row or from the
    // embedded starter; example pushes persist their bytes as a file row so
    // every version keeps a durable source link.
    let (source_file_id, archive) = if let Some(raw_file) = &body.file_id {
        let file_id = parse_path_id(raw_file)?;
        let (record, templates) = store.file_access(file_id).await?.ok_or_else(not_found)?;
        authorize_file_access(&state, &store, &auth, &record, &templates).await?;
        // Only the authorized metadata path above may be followed by a raw
        // byte load; never replace this with an ID-only file_with_data call.
        let (_, data) = store.file_with_data(file_id).await?.ok_or_else(not_found)?;
        (record.id, data)
    } else {
        let example_id = body.example_id.as_deref().unwrap_or_default();
        let archive = examples::archive(example_id).ok_or_else(not_found)?;
        let record = store
            .put_file(auth.user.id, "application/x-tar", &archive)
            .await?;
        (record.id, archive)
    };

    let validated: ValidatedArchive =
        validate_archive(&archive).map_err(|error| validation_field("archive", error))?;

    // Build-time parameter validation: every `libredev_parameter`
    // declaration must be well-formed (attributes, options, validations,
    // regexes), and the conditional `styling` extension must reference known
    // parameters without cycles — before the version row exists at all.
    if let Err(problems) = super::parameters::validate_declaration(&validated.files) {
        let mut error =
            libredev_common::Error::validation("Template parameter declarations are not valid.");
        for (field, detail) in problems {
            error = error.with_validation(field, detail);
        }
        return Err(ApiError::from(error));
    }

    let mut variable_values = BTreeMap::new();
    let mut sensitive_variable_names = std::collections::BTreeSet::new();
    if let Some(raw_inherited) = &body.inherit_variables_from_version_id {
        let inherited_id = parse_path_id(raw_inherited)?;
        // Resolve through the owning template so a caller cannot inherit
        // values from an unrelated or foreign version by guessing its id.
        store
            .version(template.id, inherited_id)
            .await?
            .ok_or_else(not_found)?;
        let inherited = store
            .version_variables(inherited_id)
            .await?
            .ok_or_else(not_found)?;
        // The inherited version's schema is the only server-side
        // sensitivity knowledge available before this import produces its
        // own; carry those flags into the new import payload so sensitive
        // values stay redacted in its logs from the first plan.
        sensitive_variable_names = inherited
            .variables
            .iter()
            .filter(|variable| variable.sensitive)
            .map(|variable| variable.name.clone())
            .collect();
        variable_values.extend(inherited.values);
    }
    variable_values.extend(body.variable_values.unwrap_or_default());

    let organization = store
        .organization(&template.organization_id.to_string())
        .await?
        .unwrap_or_else(|| OrgRecord {
            id: template.organization_id,
            name: String::new(),
            display_name: String::new(),
        });
    let input = NewVersion {
        name: body.name,
        message: body.message.unwrap_or_default(),
        readme: validated.readme,
        parameter_values: variable_values.into_iter().collect(),
        sensitive_variable_names,
    };
    // Effective claim tags for the import job: submitted tags win, omitted
    // tags inherit the active version's import job tags, and a template
    // without an active version keeps the organization default the durable
    // store already inserts. In-memory test assemblies cannot persist job
    // tags at all, so submitted tags refuse there (503) instead of
    // silently dropping the caller's claim, and an omitted field keeps the
    // historical behavior untouched.
    let effective_tags = if let Some(tags) = submitted_tags {
        if store.conn().is_none() {
            return Err(ApiError::from(libredev_common::Error::unavailable(
                "Import provisioner tags require a durable database connection.",
            )));
        }
        Some(tags)
    } else if let Some(pool) = store.conn() {
        Some(
            match super::job_tags::active_version_job_tags(&pool, template.id).await? {
                Some(inherited) => {
                    super::job_tags::normalize_inherited_tags(&inherited, auth.user.id)?
                }
                None => super::job_tags::organization_job_tags(),
            },
        )
    } else {
        None
    };
    // The version row, its import job, and the creation audit row (plus the
    // export-queue entry) commit on one transaction for durable stores;
    // validation and conflict refusals return before either write.
    let version = if let Some(db) = store.conn() {
        let mut tx = db.begin().await.map_err(tx_error)?;
        let created = store
            .create_import_version_tx(
                &mut tx,
                &actor(&auth),
                &template,
                &organization,
                source_file_id,
                &archive,
                &input,
            )
            .await?;
        if let Some(tags) = &effective_tags {
            // Same transaction as the job insert: a tagged daemon only ever
            // sees the stamped tags (claims re-read the row after commit).
            super::job_tags::stamp_import_job_tags(&mut *tx, created.import_job_id, tags)
                .await
                .map_err(tx_error)?;
        }
        crate::users::record_audit_tx(
            &state.audit,
            &mut tx,
            &created_version_event(&parts, &auth, &template, &created),
        )
        .await?;
        tx.commit().await.map_err(tx_error)?;
        created
    } else {
        let created = store
            .create_import_version(
                &actor(&auth),
                &template,
                &organization,
                source_file_id,
                &archive,
                &input,
            )
            .await?;
        crate::users::record_audit(
            &state.audit,
            &created_version_event(&parts, &auth, &template, &created),
        )
        .await?;
        created
    };
    Ok((StatusCode::CREATED, Json(version)))
}

async fn activate_version(
    State(state): State<AppState>,
    auth: AuthContext,
    parts: axum::http::request::Parts,
    extension: Option<Extension<TemplateStoreHandle>>,
    Path(raw_id): Path<String>,
    body: Bytes,
) -> ApiResult<Json<TemplateRecord>> {
    let store = resolve_store(&state, extension).await?;
    let template = visible_template(&store, &auth, parse_path_id(&raw_id)?).await?;
    require_write(&store, &auth, template.organization_id).await?;
    let body: ActivateBody = parse_json(body)?;
    let version_id = parse_path_id(&body.version_id)?;
    // Same single-transaction posture as the lifecycle mutations: refused
    // activations (unknown or non-activatable versions) write nothing.
    let activated = if let Some(db) = store.conn() {
        let mut tx = db.begin().await.map_err(tx_error)?;
        let outcome = store
            .activate_version_tx(&mut tx, template.id, version_id)
            .await?;
        let after = map_activated(outcome)?;
        crate::users::record_audit_tx(
            &state.audit,
            &mut tx,
            &activated_event(&parts, &auth, &template, &after),
        )
        .await?;
        tx.commit().await.map_err(tx_error)?;
        after
    } else {
        let outcome = store.activate_version(template.id, version_id).await?;
        let after = map_activated(outcome)?;
        crate::users::record_audit(
            &state.audit,
            &activated_event(&parts, &auth, &template, &after),
        )
        .await?;
        after
    };
    Ok(Json(*activated))
}

fn map_activated(outcome: ActivateOutcome) -> Result<Box<TemplateRecord>, ApiError> {
    match outcome {
        ActivateOutcome::Applied(template) => Ok(template),
        ActivateOutcome::TemplateNotFound | ActivateOutcome::VersionNotFound => Err(not_found()),
        ActivateOutcome::NotActivatable => Err(ApiError::from(libredev_common::Error::conflict(
            "Only a succeeded, unarchived version of this template can be activated.",
        ))),
    }
}

// ---------------------------------------------------------------------------
// Embedded examples
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize)]
struct ExampleListBody {
    examples: Vec<examples::ExampleTemplate>,
    total: usize,
}

async fn list_examples(
    State(_state): State<AppState>,
    _auth: AuthContext,
) -> ApiResult<Json<ExampleListBody>> {
    let examples = examples::examples();
    let total = examples.len();
    Ok(Json(ExampleListBody { examples, total }))
}

async fn get_example(
    State(_state): State<AppState>,
    _auth: AuthContext,
    Path(example_id): Path<String>,
) -> ApiResult<Json<examples::ExampleTemplate>> {
    examples::example(&example_id)
        .map(Json)
        .ok_or_else(not_found)
}

async fn get_example_archive(
    State(_state): State<AppState>,
    _auth: AuthContext,
    Path(example_id): Path<String>,
) -> ApiResult<Response> {
    let archive = examples::archive(&example_id).ok_or_else(not_found)?;
    let response = Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/x-tar")
        .header(
            header::CONTENT_DISPOSITION,
            format!("attachment; filename=\"{example_id}.tar\""),
        )
        .body(Body::from(archive));
    response.map_err(|error| validation(error.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::authn::AuthService;
    use crate::authn::passwords::{Argon2Params, PasswordHasher};
    use crate::authn::store::{
        Amr, AuthMethod, AuthStore, InMemoryAuthStore, NewToken, Role, TokenKind,
    };
    use crate::authn::tokens;
    use crate::templates::archive::tests::{add_file, tar_bytes};
    use crate::templates::{InMemoryTemplateStore, TemplateStore};
    use axum::body::Body as AxumBody;
    use axum::extract::Request;
    use libredev_proto::provisioner::v1 as pb;
    use tower::ServiceExt;
    use tower_http::add_extension::AddExtensionLayer;

    const BOUNDARY: &str = "unit-boundary";

    /// Build the golden-path starter archive shape used across tests.
    fn starter_archive() -> Vec<u8> {
        tar_bytes(&[
            ("libredev.yaml", &b"version: 1\n"[..]),
            ("main.tf", &b"resource \"libredev_agent\" \"a\" {}\n"[..]),
            ("README.md", &b"# Starter\n"[..]),
        ])
    }

    fn classic_schema() -> Vec<pb::TemplateVariable> {
        vec![
            pb::TemplateVariable {
                name: "image".to_owned(),
                description: "Container image".to_owned(),
                r#type: "string".to_owned(),
                default_value: "alpine".to_owned(),
                required: false,
                sensitive: false,
                ..Default::default()
            },
            pb::TemplateVariable {
                name: "token".to_owned(),
                description: "Access token".to_owned(),
                r#type: "string".to_owned(),
                default_value: "default-secret".to_owned(),
                required: true,
                sensitive: true,
                ..Default::default()
            },
        ]
    }

    fn multipart_body(field: Option<&str>, content: &[u8]) -> Vec<u8> {
        let field = field.unwrap_or(MULTIPART_FIELD);
        let mut body = Vec::new();
        body.extend_from_slice(format!("--{BOUNDARY}\r\n").as_bytes());
        body.extend_from_slice(
            format!("Content-Disposition: form-data; name=\"{field}\"\r\n\r\n").as_bytes(),
        );
        body.extend_from_slice(content);
        body.extend_from_slice(b"\r\n");
        body.extend_from_slice(format!("--{BOUNDARY}--\r\n").as_bytes());
        body
    }

    async fn member_app(
        scopes: &[&str],
        role: Role,
    ) -> (axum::Router, String, Uuid, Arc<InMemoryTemplateStore>) {
        let (app, identities, store) = users_app(&[("ada@example.com", scopes, role, true)]).await;
        let (user_id, token) = identities.into_iter().next().expect("identity");
        (app, token, user_id, store)
    }

    /// N users on one deployment and one template store: each user gets the
    /// given scopes/role and, when `member`, a membership in the seeded
    /// organization. Returns the router plus each user's `(id, token)` in
    /// request order.
    async fn users_app(
        users: &[(&str, &[&str], Role, bool)],
    ) -> (
        axum::Router,
        Vec<(Uuid, String)>,
        Arc<InMemoryTemplateStore>,
    ) {
        let config = libredev_config::Deployment::default();
        let auth_store: Arc<InMemoryAuthStore> = Arc::new(InMemoryAuthStore::new());
        let token_hasher = tokens::TokenHasher::test_default();
        let service = AuthService::with_hashers(
            auth_store.clone(),
            &config,
            PasswordHasher::new(Argon2Params::test_default()),
            token_hasher.clone(),
        );
        let store = Arc::new(InMemoryTemplateStore::new());
        let organization = Uuid::now_v7();
        store.seed_organization(organization, "default", true);

        let mut identities = Vec::new();
        for (email, scopes, role, member) in users {
            let username = email.split('@').next().expect("local part");
            let user = auth_store
                .create_user(email, username, "not-used", *role)
                .await
                .expect("user");
            let (id, secret, token) = tokens::mint("pat").expect("mint token");
            let hashed_secret = token_hasher.hash_secret(&secret).expect("hash token");
            auth_store
                .create_token(
                    &id,
                    NewToken {
                        user_id: user.id,
                        kind: TokenKind::Pat,
                        hashed_secret,
                        scopes: scopes.iter().map(|scope| (*scope).to_owned()).collect(),
                        name: "templates-test".to_owned(),
                        lifetime_secs: 3600,
                        absolute_lifetime_secs: Some(3600),
                        auth_method: AuthMethod::Password,
                        amr: Amr::PWD,
                        pending_mfa: false,
                        csrf_token: None,
                    },
                )
                .await
                .expect("token");
            if *member {
                store.seed_membership(user.id, organization);
            }
            identities.push((user.id, token));
        }

        let state = AppState::new(config);
        let handle: TemplateStoreHandle = store.clone();
        // Mirrors the production wiring: templates routes sit inside the
        // auth-service extension layer (router::api_router_with_auth).
        let api = Router::new()
            .merge(templates_routes())
            .layer(Extension(handle))
            .layer(AddExtensionLayer::new(service))
            .with_state(state);
        (Router::new().nest("/api/v1", api), identities, store)
    }

    async fn send(
        app: &axum::Router,
        method: axum::http::Method,
        uri: &str,
        token: Option<&str>,
        content_type: Option<&str>,
        body: Vec<u8>,
    ) -> (StatusCode, serde_json::Value) {
        let mut builder = Request::builder().method(method.clone()).uri(uri);
        if let Some(token) = token {
            builder = builder.header(header::AUTHORIZATION, format!("Bearer {token}"));
        }
        if let Some(content_type) = content_type {
            builder = builder.header(header::CONTENT_TYPE, content_type);
        }
        let response = app
            .clone()
            .oneshot(builder.body(AxumBody::from(body)).expect("request"))
            .await
            .expect("response");
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .expect("body");
        let json = serde_json::from_slice(&bytes).unwrap_or_else(|_| {
            serde_json::Value::String(String::from_utf8_lossy(&bytes).into_owned())
        });
        (status, json)
    }

    async fn upload(app: &axum::Router, token: &str, content: &[u8]) -> serde_json::Value {
        let (status, body) = send(
            app,
            axum::http::Method::POST,
            "/api/v1/files",
            Some(token),
            Some(&format!("multipart/form-data; boundary={BOUNDARY}")),
            multipart_body(Some(MULTIPART_FIELD), content),
        )
        .await;
        assert!(
            status == StatusCode::CREATED || status == StatusCode::OK,
            "upload failed: {status} {body}"
        );
        body
    }

    async fn create_template(app: &axum::Router, token: &str, name: &str) -> serde_json::Value {
        let (status, body) = send(
            app,
            axum::http::Method::POST,
            "/api/v1/templates",
            Some(token),
            Some("application/json"),
            json!({ "name": name }).to_string().into_bytes(),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        body
    }

    #[tokio::test]
    async fn golden_path_upload_version_activate() {
        let (app, token, user_id, store) =
            member_app(&["read", SCOPE_TEMPLATE_MANAGE], Role::Member).await;
        assert!(!user_id.is_nil());

        // File upload and de-duplication.
        let archive = starter_archive();
        let first = upload(&app, &token, &archive).await;
        assert_eq!(first["hash"].as_str().map(str::len), Some(64));
        let second = upload(&app, &token, &archive).await;
        assert_eq!(second["id"], first["id"]);
        assert_eq!(second["hash"], first["hash"]);

        // Template creation and readback.
        let template = create_template(&app, &token, "docker").await;
        let template_id = template["id"].as_str().expect("id").to_owned();
        assert_eq!(template["provisioner"], "terraform");
        assert!(template["active_version_id"].is_null());

        // Version from the uploaded file.
        let (status, version) = send(
            &app,
            axum::http::Method::POST,
            &format!("/api/v1/templates/{template_id}/versions"),
            Some(&token),
            Some("application/json"),
            json!({
                "file_id": first["id"],
                "name": "v1",
                "message": "initial",
                "parameter_values": {"image": "alpine"},
            })
            .to_string()
            .into_bytes(),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{version}");
        assert_eq!(version["name"], "v1");
        assert_eq!(version["job_status"], "pending");
        assert_eq!(version["readme"], "# Starter\n");
        assert!(version["source_file_id"].is_string());
        let version_id = version["id"].as_str().expect("id").to_owned();

        // Listing and single fetch.
        let (status, list) = send(
            &app,
            axum::http::Method::GET,
            &format!("/api/v1/templates/{template_id}/versions"),
            Some(&token),
            None,
            Vec::new(),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(list["total"], 1);
        assert_eq!(list["items"][0]["id"], version_id);
        let (_, single) = send(
            &app,
            axum::http::Method::GET,
            &format!("/api/v1/templates/{template_id}/versions/{version_id}"),
            Some(&token),
            None,
            Vec::new(),
        )
        .await;
        assert_eq!(single["import_job_id"], version["import_job_id"]);

        // Activation waits for the import job to succeed.
        #[allow(clippy::items_after_statements)] // test helper kept at its use site
        async fn activate(
            app: &axum::Router,
            token: &str,
            template_id: &str,
            version_id: &str,
        ) -> (StatusCode, serde_json::Value) {
            send(
                app,
                axum::http::Method::PUT,
                &format!("/api/v1/templates/{template_id}/versions/active"),
                Some(token),
                Some("application/json"),
                json!({ "version_id": version_id }).to_string().into_bytes(),
            )
            .await
        }
        let (status, body) = activate(&app, &token, &template_id, &version_id).await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        store.complete_job(Uuid::parse_str(&version_id).expect("uuid"));
        let (status, active) = activate(&app, &token, &template_id, &version_id).await;
        assert_eq!(status, StatusCode::OK, "{active}");
        assert_eq!(active["active_version_id"], version_id);

        // Archived versions are refused again.
        store.archive_version(Uuid::parse_str(&version_id).expect("uuid"));
        let (status, _) = activate(&app, &token, &template_id, &version_id).await;
        assert_eq!(status, StatusCode::CONFLICT);

        // The template list shows the activated template to its member.
        let (_, list) = send(
            &app,
            axum::http::Method::GET,
            "/api/v1/templates",
            Some(&token),
            None,
            Vec::new(),
        )
        .await;
        assert_eq!(list["total"], 1);
        assert_eq!(list["items"][0]["id"], template_id);
    }

    #[tokio::test]
    async fn authn_and_scope_boundaries() {
        // No credential: 401 envelope.
        let (app, _token, _, _) = member_app(&[SCOPE_TEMPLATE_MANAGE], Role::Member).await;
        let (status, body) = send(
            &app,
            axum::http::Method::GET,
            "/api/v1/templates",
            None,
            None,
            Vec::new(),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(body["code"], "UNAUTHENTICATED");

        // Missing scope: 403 with the template:manage message from the
        // shared scope guard.
        let (read_only_app, read_only_token, _, _) = member_app(&["read"], Role::Member).await;
        let (status, body) = send(
            &read_only_app,
            axum::http::Method::POST,
            "/api/v1/templates",
            Some(&read_only_token),
            Some("application/json"),
            json!({ "name": "docker" }).to_string().into_bytes(),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        assert_eq!(body["code"], "FORBIDDEN");

        // Site owners bypass organization membership.
        let (owner_app, owner_token, _, store) =
            member_app(&[SCOPE_TEMPLATE_MANAGE], Role::Owner).await;
        let _ = &store;
        let created = create_template(&owner_app, &owner_token, "owned").await;
        assert!(created["id"].is_string());

        // A member of a foreign organization cannot see or write the
        // template (existence hidden on reads, 403 on writes).
        let foreign_id = Uuid::parse_str(created["id"].as_str().unwrap()).expect("uuid");
        let (other_app, other_token, _, other_store) =
            member_app(&[SCOPE_TEMPLATE_MANAGE], Role::Member).await;
        let other_org = Uuid::now_v7();
        other_store.seed_organization(other_org, "other", false);
        // The foreign member has no membership in the template's org.
        let (status, body) = send(
            &other_app,
            axum::http::Method::GET,
            &format!("/api/v1/templates/{foreign_id}"),
            Some(&other_token),
            None,
            Vec::new(),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
        assert_eq!(body["code"], "NOT_FOUND");
    }

    #[tokio::test]
    async fn flat_version_read_shares_the_nested_posture() {
        let (app, token, _, _) = member_app(&[SCOPE_TEMPLATE_MANAGE], Role::Member).await;
        let file = upload(&app, &token, &starter_archive()).await;
        let template = create_template(&app, &token, "docker").await;
        let template_id = template["id"].as_str().expect("id").to_owned();
        let (status, version) = send(
            &app,
            axum::http::Method::POST,
            &format!("/api/v1/templates/{template_id}/versions"),
            Some(&token),
            Some("application/json"),
            json!({ "file_id": file["id"], "name": "v1" })
                .to_string()
                .into_bytes(),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{version}");
        let version_id = version["id"].as_str().expect("id").to_owned();

        // The flat canonical read answers with the nested GET's exact body.
        let (status, flat) = send(
            &app,
            axum::http::Method::GET,
            &format!("/api/v1/versions/{version_id}"),
            Some(&token),
            None,
            Vec::new(),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{flat}");
        let (_, nested) = send(
            &app,
            axum::http::Method::GET,
            &format!("/api/v1/templates/{template_id}/versions/{version_id}"),
            Some(&token),
            None,
            Vec::new(),
        )
        .await;
        assert_eq!(flat, nested);
        assert_eq!(flat["name"], "v1");

        // Unknown ids and non-UUID segments keep the 404 posture.
        for raw in [Uuid::now_v7().to_string(), "not-a-uuid".to_owned()] {
            let (status, body) = send(
                &app,
                axum::http::Method::GET,
                &format!("/api/v1/versions/{raw}"),
                Some(&token),
                None,
                Vec::new(),
            )
            .await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
            assert_eq!(body["code"], "NOT_FOUND");
        }
    }

    #[tokio::test]
    async fn validation_and_conflict_matrix() {
        let (app, token, _, store) = member_app(&[SCOPE_TEMPLATE_MANAGE], Role::Member).await;
        // Bad template name.
        let (status, body) = send(
            &app,
            axum::http::Method::POST,
            "/api/v1/templates",
            Some(&token),
            Some("application/json"),
            json!({ "name": "Bad Name!" }).to_string().into_bytes(),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(body["validations"][0]["field"], "name");

        // Duplicate template names conflict (409).
        create_template(&app, &token, "docker").await;
        let (status, body) = send(
            &app,
            axum::http::Method::POST,
            "/api/v1/templates",
            Some(&token),
            Some("application/json"),
            json!({ "name": "docker" }).to_string().into_bytes(),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        assert_eq!(body["code"], "CONFLICT");

        let template = create_template(&app, &token, "second").await;
        let template_id = template["id"].as_str().unwrap().to_owned();

        // Exactly one of file_id/example_id.
        let (status, body) = send(
            &app,
            axum::http::Method::POST,
            &format!("/api/v1/templates/{template_id}/versions"),
            Some(&token),
            Some("application/json"),
            json!({}).to_string().into_bytes(),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");

        // Unknown file id hides existence.
        let (status, _) = send(
            &app,
            axum::http::Method::POST,
            &format!("/api/v1/templates/{template_id}/versions"),
            Some(&token),
            Some("application/json"),
            json!({ "file_id": Uuid::now_v7().to_string() })
                .to_string()
                .into_bytes(),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);

        // Non-UUID template id is 404, not 400.
        let (status, body) = send(
            &app,
            axum::http::Method::GET,
            "/api/v1/templates/not-a-uuid",
            Some(&token),
            None,
            Vec::new(),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
        assert_eq!(body["code"], "NOT_FOUND");

        // Uploading a non-archive and then creating a version from it: the
        // files endpoint stores any bytes; the version endpoint validates.
        let file = upload(&app, &token, b"definitely not a tar").await;
        let (status, body) = send(
            &app,
            axum::http::Method::POST,
            &format!("/api/v1/templates/{template_id}/versions"),
            Some(&token),
            Some("application/json"),
            json!({ "file_id": file["id"], "name": "v1" })
                .to_string()
                .into_bytes(),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(body["validations"][0]["field"], "archive");
        let _ = &store;

        // Duplicate version names conflict; auto names keep incrementing.
        let archive = starter_archive();
        let file = upload(&app, &token, &archive).await;
        #[allow(clippy::items_after_statements)] // test helper kept at its use site
        async fn post_version(
            app: &axum::Router,
            token: &str,
            template_id: &str,
            file: &serde_json::Value,
            name: Option<&str>,
        ) -> (StatusCode, serde_json::Value) {
            let body = match name {
                Some(name) => json!({ "file_id": file["id"], "name": name }),
                None => json!({ "file_id": file["id"] }),
            };
            send(
                app,
                axum::http::Method::POST,
                &format!("/api/v1/templates/{template_id}/versions"),
                Some(token),
                Some("application/json"),
                body.to_string().into_bytes(),
            )
            .await
        }
        let (status, _) = post_version(&app, &token, &template_id, &file, Some("v1")).await;
        assert_eq!(status, StatusCode::CREATED);
        let (status, body) = post_version(&app, &token, &template_id, &file, Some("v1")).await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        let (_, auto1) = post_version(&app, &token, &template_id, &file, None).await;
        assert_eq!(auto1["name"], "auto-1");
        let (_, auto2) = post_version(&app, &token, &template_id, &file, None).await;
        assert_eq!(auto2["name"], "auto-2");
    }

    #[tokio::test]
    async fn classic_variables_redact_secrets_and_inherit_into_new_versions() {
        let (app, token, _, store) = member_app(&[SCOPE_TEMPLATE_MANAGE], Role::Member).await;
        let file = upload(&app, &token, &starter_archive()).await;
        let template = create_template(&app, &token, "variables").await;
        let template_id = template["id"].as_str().expect("id").to_owned();
        let (status, first) = send(
            &app,
            axum::http::Method::POST,
            &format!("/api/v1/templates/{template_id}/versions"),
            Some(&token),
            Some("application/json"),
            json!({
                "file_id": file["id"],
                "name": "v1",
                "variable_values": {"image": "alpine", "token": "secret"}
            })
            .to_string()
            .into_bytes(),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{first}");
        let first_id = Uuid::parse_str(first["id"].as_str().expect("id")).expect("uuid");
        store.complete_job(first_id);
        store.set_import_schema(first_id, classic_schema());

        let (status, variables) = send(
            &app,
            axum::http::Method::GET,
            &format!("/api/v1/templates/{template_id}/versions/{first_id}/variables"),
            Some(&token),
            None,
            Vec::new(),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{variables}");
        assert_eq!(variables[0]["name"], "image");
        assert_eq!(variables[0]["value"], "alpine");
        assert_eq!(variables[1]["value"], "*redacted*");
        assert_eq!(variables[1]["default_value"], "*redacted*");
        assert_eq!(variables[1]["has_value"], true);

        let (status, source) = send(
            &app,
            axum::http::Method::GET,
            &format!("/api/v1/templates/{template_id}/versions/{first_id}/source"),
            Some(&token),
            None,
            Vec::new(),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{source}");
        assert_eq!(source["version_id"], first_id.to_string());
        assert_eq!(source["files"].as_array().map(Vec::len), Some(3));
        assert_eq!(source["files"][0]["path"], "libredev.yaml");
        assert_eq!(source["files"][1]["path"], "main.tf");
        assert_eq!(source["files"][2]["path"], "README.md");

        // Existing imports may contain duplicate normal entries. They remain
        // valid, but the editor refuses to silently collapse them on save.
        // Both entries carry real Terraform: version creation parses every
        // `.tf` entry for parameter declarations, and this test is about the
        // duplicate path (`main.tf` == `./main.tf`), not malformed sources.
        let duplicate_file = upload(
            &app,
            &token,
            &tar_bytes(&[
                ("main.tf", b"variable \"image\" {}\n"),
                ("./main.tf", b"variable \"token\" {}\n"),
            ]),
        )
        .await;
        let (status, duplicate) = send(
            &app,
            axum::http::Method::POST,
            &format!("/api/v1/templates/{template_id}/versions"),
            Some(&token),
            Some("application/json"),
            json!({"file_id": duplicate_file["id"], "name": "duplicates"})
                .to_string()
                .into_bytes(),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{duplicate}");
        let duplicate_id = duplicate["id"].as_str().expect("id");
        let (status, body) = send(
            &app,
            axum::http::Method::GET,
            &format!("/api/v1/templates/{template_id}/versions/{duplicate_id}/source"),
            Some(&token),
            None,
            Vec::new(),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");

        // Blank sensitive replacements are omitted by the UI. The server
        // inherits the old explicit value while applying the image overlay.
        let (status, second) = send(
            &app,
            axum::http::Method::POST,
            &format!("/api/v1/templates/{template_id}/versions"),
            Some(&token),
            Some("application/json"),
            json!({
                "file_id": file["id"],
                "name": "v2",
                "inherit_variables_from_version_id": first_id,
                "variable_values": {"image": "debian"}
            })
            .to_string()
            .into_bytes(),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{second}");
        let second_id = Uuid::parse_str(second["id"].as_str().expect("id")).expect("uuid");
        store.complete_job(second_id);
        store.set_import_schema(second_id, classic_schema());
        let (status, variables) = send(
            &app,
            axum::http::Method::GET,
            &format!("/api/v1/templates/{template_id}/versions/{second_id}/variables"),
            Some(&token),
            None,
            Vec::new(),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{variables}");
        assert_eq!(variables[0]["value"], "debian");
        assert_eq!(variables[1]["has_value"], true, "secret was inherited");
        assert_eq!(variables[1]["value"], "*redacted*");

        // Inheritance is resolved through the owning template, not by a bare
        // version id that could belong to somebody else's template.
        let other = create_template(&app, &token, "other").await;
        let other_id = other["id"].as_str().expect("id");
        let (status, body) = send(
            &app,
            axum::http::Method::POST,
            &format!("/api/v1/templates/{other_id}/versions"),
            Some(&token),
            Some("application/json"),
            json!({
                "file_id": file["id"],
                "inherit_variables_from_version_id": first_id
            })
            .to_string()
            .into_bytes(),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    }

    #[tokio::test]
    async fn variable_and_source_reads_require_manage_scope() {
        let (app, token, user_id, store) = member_app(&["read"], Role::Member).await;
        let organization = store
            .default_organization()
            .await
            .expect("organization lookup")
            .expect("default organization");
        let actor = Actor {
            id: user_id,
            username: "ada".to_owned(),
            email: "ada@example.com".to_owned(),
        };
        let template = store
            .create_template(
                &actor,
                organization.id,
                &NewTemplate {
                    name: "private-source".to_owned(),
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
        let file = store
            .put_file(user_id, "application/x-tar", &starter_archive())
            .await
            .expect("file");
        let version = store
            .create_import_version(
                &actor,
                &template,
                &organization,
                file.id,
                &starter_archive(),
                &NewVersion::default(),
            )
            .await
            .expect("version");
        store.complete_job(version.id);
        store.set_import_schema(version.id, classic_schema());

        for suffix in ["variables", "source"] {
            let (status, body) = send(
                &app,
                axum::http::Method::GET,
                &format!(
                    "/api/v1/templates/{}/versions/{}/{suffix}",
                    template.id, version.id
                ),
                Some(&token),
                None,
                Vec::new(),
            )
            .await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{suffix}: {body}");
        }
    }

    #[tokio::test]
    async fn example_push_and_archive() {
        let (app, token, _, _) = member_app(&[SCOPE_TEMPLATE_MANAGE], Role::Member).await;

        let (status, listing) = send(
            &app,
            axum::http::Method::GET,
            "/api/v1/templates/examples",
            Some(&token),
            None,
            Vec::new(),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(listing["examples"][0]["id"], examples::DOCKER_LOCAL_ID);

        let (status, archive) = send(
            &app,
            axum::http::Method::GET,
            &format!(
                "/api/v1/templates/examples/{}/archive",
                examples::DOCKER_LOCAL_ID
            ),
            Some(&token),
            None,
            Vec::new(),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        // The `send` helper JSON-fails on binary bodies and falls back to a
        // lossy string; just require non-empty content.
        assert!(!archive.as_str().unwrap_or_default().is_empty() || archive.is_object());

        // An example push creates the version without a separate upload.
        let template = create_template(&app, &token, "from-example").await;
        let template_id = template["id"].as_str().unwrap().to_owned();
        let (status, version) = send(
            &app,
            axum::http::Method::POST,
            &format!("/api/v1/templates/{template_id}/versions"),
            Some(&token),
            Some("application/json"),
            json!({ "example_id": examples::DOCKER_LOCAL_ID })
                .to_string()
                .into_bytes(),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{version}");
        assert_eq!(version["name"], "auto-1");
        assert_eq!(version["readme"], "");

        // Unknown examples are 404.
        let (status, _) = send(
            &app,
            axum::http::Method::GET,
            "/api/v1/templates/examples/nope",
            Some(&token),
            None,
            Vec::new(),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn file_upload_requires_the_file_field() {
        let (app, token, _, _) = member_app(&["read", SCOPE_TEMPLATE_MANAGE], Role::Member).await;
        let (status, body) = send(
            &app,
            axum::http::Method::POST,
            "/api/v1/files",
            Some(&token),
            Some(&format!("multipart/form-data; boundary={BOUNDARY}")),
            multipart_body(Some("other"), b"payload"),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(body["validations"][0]["field"], "file");

        // Symlink-only archives are rejected at version creation.
        let mut builder = tar::Builder::new(Vec::new());
        add_file(&mut builder, "libredev.yaml", b"v: 1\n");
        let mut header = tar::Header::new_ustar();
        header.set_entry_type(tar::EntryType::Symlink);
        header.set_path("evil.tf").expect("path");
        header.set_link_name("/etc/passwd").expect("link");
        // tar 0.4.x rejects a NUL size field when reading entries back.
        header.set_size(0);
        header.set_cksum();
        builder.append(&header, std::io::empty()).expect("append");
        let archive = builder.into_inner().expect("tar");
        let file = upload(&app, &token, &archive).await;
        let template = create_template(&app, &token, "strict").await;
        let template_id = template["id"].as_str().unwrap().to_owned();
        let (status, body) = send(
            &app,
            axum::http::Method::POST,
            &format!("/api/v1/templates/{template_id}/versions"),
            Some(&token),
            Some("application/json"),
            json!({ "file_id": file["id"] }).to_string().into_bytes(),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    }

    // -- upload scope gate (scope-contract finding A) --------------------

    async fn post_files(
        app: &axum::Router,
        token: &str,
        field: Option<&str>,
        content: &[u8],
    ) -> (StatusCode, serde_json::Value) {
        send(
            app,
            axum::http::Method::POST,
            "/api/v1/files",
            Some(token),
            Some(&format!("multipart/form-data; boundary={BOUNDARY}")),
            multipart_body(field, content),
        )
        .await
    }

    #[tokio::test]
    async fn upload_gate_rejects_credentials_without_an_upload_scope() {
        for scopes in [
            vec![],
            vec!["read"],
            vec!["workspace:update"],
            vec!["audit_log:read"],
            vec!["token:manage", "user:manage"],
        ] {
            let (app, token, _, _) = member_app(&scopes, Role::Member).await;
            // The body shape would pass multipart validation and then fail
            // with `400` (`wrong-field`); a `403` instead proves the gate
            // runs before the body is parsed at all.
            let (status, body) = post_files(&app, &token, Some("wrong-field"), b"payload").await;
            assert_eq!(status, StatusCode::FORBIDDEN, "scopes {scopes:?}: {body}");
        }
    }

    #[tokio::test]
    async fn upload_gate_accepts_the_upload_scope_and_documented_alias() {
        // `file:create` alone uploads (no template scope required).
        let (app, token, _, _) = member_app(&[SCOPE_FILE_CREATE], Role::Member).await;
        let body = upload(&app, &token, b"only-the-upload-scope").await;
        assert!(body["id"].is_string(), "{body}");
        // `template:manage` stays the documented publisher compatibility alias.
        let (app, token, _, _) = member_app(&[SCOPE_TEMPLATE_MANAGE], Role::Member).await;
        upload(&app, &token, b"publisher-compat").await;
        // Site owners need nothing beyond the upload verb...
        let (app, token, _, _) = member_app(&[SCOPE_FILE_CREATE], Role::Owner).await;
        upload(&app, &token, b"owner-upload").await;
        // ...and everything-scope credentials (browser sessions) pass.
        let (app, token, _, _) = member_app(&["libredev:all"], Role::Member).await;
        upload(&app, &token, b"all-scope").await;
    }

    #[tokio::test]
    async fn upload_gate_denies_resource_restricted_credentials() {
        // A `resource:<uuid>` allow-list can never contain a brand-new file
        // id, so creation fails closed for restricted credentials —
        // independent of how broad the scope names are.
        for scopes in [
            vec![
                "file:create".to_owned(),
                crate::authn::store::resource_scope_entry(Uuid::new_v4()),
            ],
            vec![
                "libredev:all".to_owned(),
                crate::authn::store::resource_scope_entry(Uuid::new_v4()),
            ],
        ] {
            let refs: Vec<&str> = scopes.iter().map(String::as_str).collect();
            let (app, token, _, _) = member_app(&refs, Role::Owner).await;
            let (status, body) =
                post_files(&app, &token, Some(MULTIPART_FIELD), b"restricted").await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{scopes:?}: {body}");
        }
    }

    #[tokio::test]
    async fn upload_gate_keeps_dedup_and_creator_reads_working() {
        let (app, token, _, _) = member_app(&[SCOPE_FILE_CREATE, "read"], Role::Member).await;
        let first = upload(&app, &token, b"dedup-bytes").await;
        let second = upload(&app, &token, b"dedup-bytes").await;
        assert_eq!(first["id"], second["id"], "dedup preserved");
        let (status, _) = send(
            &app,
            axum::http::Method::GET,
            &format!("/api/v1/files/{}", first["id"].as_str().expect("id")),
            Some(&token),
            None,
            Vec::new(),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "creator read preserved");
    }

    #[tokio::test]
    async fn upload_gate_is_creator_scoped_across_organizations() {
        // ada is an organization member, bob belongs to no organization:
        // uploads are the creator floor (organization-agnostic), but each
        // other user's uploads stay hidden (existence-hiding `404`s).
        let bytes = b"cross-tenant-bytes";
        let (app, identities, _) = users_app(&[
            (
                "ada@example.com",
                &[SCOPE_FILE_CREATE, "read"][..],
                Role::Member,
                true,
            ),
            (
                "bob@example.com",
                &[SCOPE_FILE_CREATE, "read"][..],
                Role::Member,
                false,
            ),
        ])
        .await;
        let (ada, bob) = (&identities[0], &identities[1]);
        let (_, ada_token) = ada;
        let (_, bob_token) = bob;
        let ada_file = upload(&app, ada_token, bytes).await;
        let bob_file = upload(&app, bob_token, bytes).await;
        assert_ne!(
            ada_file["id"], bob_file["id"],
            "dedup is creator-namespaced, not global"
        );
        for (token, file) in [
            (ada_token.as_str(), &ada_file["id"]),
            (bob_token.as_str(), &bob_file["id"]),
        ] {
            let (status, _) = send(
                &app,
                axum::http::Method::GET,
                &format!("/api/v1/files/{}", file.as_str().expect("id")),
                Some(token),
                None,
                Vec::new(),
            )
            .await;
            assert_eq!(status, StatusCode::OK, "creator reads own upload");
        }
        for (token, file) in [
            (bob_token.as_str(), &ada_file["id"]),
            (ada_token.as_str(), &bob_file["id"]),
        ] {
            let (status, _) = send(
                &app,
                axum::http::Method::GET,
                &format!("/api/v1/files/{}", file.as_str().expect("id")),
                Some(token),
                None,
                Vec::new(),
            )
            .await;
            assert_eq!(status, StatusCode::NOT_FOUND, "foreign upload stays hidden");
        }
    }
}
