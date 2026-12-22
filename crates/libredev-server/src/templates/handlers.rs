//! HTTP surface for `/api/v1/files` and `/api/v1/templates*`.

use std::collections::BTreeMap;
use std::sync::Arc;

use axum::body::Body;
use axum::extract::{DefaultBodyLimit, Multipart, Path, Query, State};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Extension, Json, Router};
use bytes::Bytes;
use serde::{Deserialize, Serialize};
use serde_json::json;
use uuid::Uuid;

use crate::authn::middleware::AuthContext;
use crate::authn::store::Role;
use crate::{ApiError, ApiResult, AppState};

use super::archive::{MAX_UPLOAD_BYTES, MULTIPART_FIELD, ValidatedArchive, validate_archive};
use super::examples;
use super::store::{
    ActivateOutcome, Actor, NewTemplate, NewVersion, OrgRecord, SqlTemplateStore, TemplateRecord,
    TemplateStoreHandle, VersionRecord,
};

/// Token scope every template write requires (authn `SCOPES`).
const SCOPE_TEMPLATE_MANAGE: &str = "template:manage";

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
}

// ---------------------------------------------------------------------------
// Shared plumbing
// ---------------------------------------------------------------------------

fn validation(detail: impl Into<String>) -> ApiError {
    let detail: String = detail.into();
    ApiError::from(libredev_common::Error::validation("Invalid request.").with_detail(detail))
}

fn validation_field(field: &str, detail: impl Into<String>) -> ApiError {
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

/// Resolve the store handle: an injected extension (unit tests) or a store
/// over the shared pool. Without either, the domain honestly reports 503.
#[allow(clippy::unused_async)] // uniform async seam for injected and pooled stores
async fn resolve_store(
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
async fn visible_template(
    store: &TemplateStoreHandle,
    auth: &AuthContext,
    template_id: Uuid,
) -> ApiResult<TemplateRecord> {
    let template = store.template(template_id).await?.ok_or_else(not_found)?;
    if site_admin(auth)
        || store
            .is_member(auth.user.id, template.organization_id)
            .await?
    {
        return Ok(template);
    }
    Err(not_found())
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

fn parse_json<T: serde::de::DeserializeOwned>(bytes: Bytes) -> ApiResult<T> {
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
/// 400 without the `file` field or with an empty body; 401/403 from the
/// auth extractor; 413 over the body limit; 500 on store failure.
async fn upload_file(
    State(state): State<AppState>,
    auth: AuthContext,
    extension: Option<Extension<TemplateStoreHandle>>,
    upload: Option<Multipart>,
) -> ApiResult<Response> {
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
    #[serde(default)]
    provisioner: Option<String>,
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
    let items = store.list_templates(admin, &organization_ids).await?;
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
    let template = store
        .create_template(
            &actor(&auth),
            organization.id,
            &NewTemplate {
                name: body.name,
                display_name: body.display_name.unwrap_or_default(),
                description: body.description.unwrap_or_default(),
                icon: body.icon.unwrap_or_default(),
                provisioner: provisioner.to_owned(),
            },
        )
        .await?;
    Ok((StatusCode::CREATED, Json(template)))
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
    #[serde(default)]
    parameter_values: Option<BTreeMap<String, String>>,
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

    // Source bytes come either from an uploaded `files` row or from the
    // embedded starter; example pushes persist their bytes as a file row so
    // every version keeps a durable source link.
    let (source_file_id, archive) = if let Some(raw_file) = &body.file_id {
        let file_id = parse_path_id(raw_file)?;
        let (record, data) = store.file_with_data(file_id).await?.ok_or_else(not_found)?;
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
    let organization = store
        .organization(&template.organization_id.to_string())
        .await?
        .unwrap_or_else(|| OrgRecord {
            id: template.organization_id,
            name: String::new(),
            display_name: String::new(),
        });
    let version = store
        .create_import_version(
            &actor(&auth),
            &template,
            &organization,
            source_file_id,
            &archive,
            &NewVersion {
                name: body.name,
                message: body.message.unwrap_or_default(),
                readme: validated.readme,
                parameter_values: body
                    .parameter_values
                    .unwrap_or_default()
                    .into_iter()
                    .collect(),
            },
        )
        .await?;
    Ok((StatusCode::CREATED, Json(version)))
}

async fn activate_version(
    State(state): State<AppState>,
    auth: AuthContext,
    extension: Option<Extension<TemplateStoreHandle>>,
    Path(raw_id): Path<String>,
    body: Bytes,
) -> ApiResult<Json<TemplateRecord>> {
    let store = resolve_store(&state, extension).await?;
    let template = visible_template(&store, &auth, parse_path_id(&raw_id)?).await?;
    require_write(&store, &auth, template.organization_id).await?;
    let body: ActivateBody = parse_json(body)?;
    let version_id = parse_path_id(&body.version_id)?;
    match store.activate_version(template.id, version_id).await? {
        ActivateOutcome::Applied(template) => Ok(Json(*template)),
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
    use crate::templates::InMemoryTemplateStore;
    use crate::templates::archive::tests::{add_file, tar_bytes};
    use axum::body::Body as AxumBody;
    use axum::extract::Request;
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
        let config = libredev_config::Deployment::default();
        let auth_store: Arc<InMemoryAuthStore> = Arc::new(InMemoryAuthStore::new());
        let user = auth_store
            .create_user("ada@example.com", "ada", "not-used", role)
            .await
            .expect("user");
        let token_hasher = tokens::TokenHasher::test_default();
        let service = AuthService::with_hashers(
            auth_store.clone(),
            &config,
            PasswordHasher::new(Argon2Params::test_default()),
            token_hasher.clone(),
        );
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

        let store = Arc::new(InMemoryTemplateStore::new());
        let organization = Uuid::now_v7();
        store.seed_organization(organization, "default", true);
        store.seed_membership(user.id, organization);

        let state = AppState::new(config);
        let handle: TemplateStoreHandle = store.clone();
        // Mirrors the production wiring: templates routes sit inside the
        // auth-service extension layer (router::api_router_with_auth).
        let api = Router::new()
            .merge(templates_routes())
            .layer(Extension(handle))
            .layer(AddExtensionLayer::new(service))
            .with_state(state);
        (Router::new().nest("/api/v1", api), token, user.id, store)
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
}
