//! Template lifecycle surface: metadata PATCH, safe DELETE, and version
//! archive/unarchive (spec 04 "Template lifecycle" / "Version lifecycle").
//!
//! Unlike the catalog's membership-based `require_write`, these routes are
//! authorized through the `role_grants` engine per action: `Update` for
//! metadata and archive changes, `Delete` for template removal. Creators
//! keep an owner floor; organization members need an explicit `template`
//! grant, so a plain member can read but not edit (403).

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{patch, post};
use axum::{Extension, Json, Router};
use libredev_common::Error;
use libredev_types::templates::UpdateTemplateRequest;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::PgPool;
use uuid::Uuid;

use crate::audit::{AuditAction, AuditDiffField, AuditEvent, AuditResource, AuditResourceType};
use crate::authn::AuthContext;
use crate::authn::store::Role;
use crate::authorization::{Acl, Action, Authz, evaluate, resources};
use crate::{ApiError, ApiResult, AppState};

use super::store::{
    CleanupVersionsOutcome, SetArchivedOutcome, SqlTemplateStore, StoreError, TemplatePatch,
    TemplateRecord, TemplateStoreHandle, UpdateTemplateOutcome, VersionRecord, WorkspaceUsage,
};

const SCOPE_TEMPLATE_MANAGE: &str = "template:manage";

/// Live-workspace names listed in a delete-conflict message before the
/// count tail (`… (alpha, beta and 4 more)`).
const REPORTED_WORKSPACES: usize = 5;

/// Routes for template and version lifecycle mutations. Mounted under
/// `/api/v1/templates` alongside the catalog and control routes.
#[must_use]
pub fn routes() -> Router<AppState> {
    Router::new()
        .route(
            "/templates/{template_id}",
            patch(update_template).delete(delete_template),
        )
        .route(
            "/templates/{template_id}/versions/{version_id}",
            patch(set_version_archived),
        )
        .route(
            "/templates/{template_id}/versions/cleanup",
            post(cleanup_template_versions),
        )
}

/// Body for `PATCH /templates/{id}/versions/{version_id}`. Only the
/// archive flag is mutable here; activation lives on the promote routes.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SetVersionArchivedRequest {
    /// `true` archives the version (no longer startable or activatable);
    /// `false` restores it to the activatable pool.
    pub archived: bool,
}

/// Body for `POST /templates/{id}/versions/cleanup`. An empty object runs
/// the full sweep; `failed_only` narrows it to versions whose import job
/// failed. The eligibility predicate (no newest-build consumer, never the
/// active version) is evaluated server-side only — no body can name or
/// widen the set of versions to archive.
#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CleanupVersionsRequest {
    /// Restrict the sweep to versions whose import job status is `failed`.
    pub failed_only: bool,
}

/// Reply body of the bulk cleanup: exactly the version ids this call
/// archived, oldest first. An idempotent replay answers an empty list.
#[derive(Debug, Serialize)]
pub struct CleanupVersionsResponse {
    pub archived_version_ids: Vec<Uuid>,
}

/// Query flags for `DELETE /templates/{id}`.
#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DeleteTemplateQuery {
    /// Delete despite live workspaces. Without it the route answers
    /// `409` listing the consuming workspaces so callers can react.
    pub force: bool,
}

fn unavailable(what: &str) -> ApiError {
    ApiError::from(Error::unavailable(what.to_owned()))
}

/// House-style body refusal: malformed/unknown-field JSON bodies answer the
/// 400 validation envelope (same shape as `workspaces::scheduling`), never
/// axum's bare rejection status.
fn body_error(error: axum::extract::rejection::JsonRejection, noun: &str) -> ApiError {
    ApiError::from(
        Error::validation(format!("Request body must be a valid {noun} document."))
            .with_detail(error.body_text()),
    )
}

fn not_found() -> ApiError {
    ApiError::from(Error::not_found())
}

fn parse_path_id(raw: &str) -> Result<Uuid, ApiError> {
    Uuid::parse_str(raw).map_err(|_| not_found())
}

fn store_error(error: StoreError) -> ApiError {
    ApiError::from(error)
}

fn template_resource(template: &TemplateRecord) -> crate::authorization::Resource {
    crate::authorization::Resource::new(resources::TEMPLATE)
        .with_id(template.id)
        .with_owner(template.created_by)
        .in_org(template.organization_id)
        .with_acl(Acl::from_columns(&template.user_acl, &template.group_acl))
}

/// Per-action RBAC with the creator-owner floor the control surface uses.
/// Existence-hiding: templates the caller cannot even read answer `404`,
/// readable-but-insufficient answers `403`.
async fn authorize_template(
    pool: &PgPool,
    auth: &AuthContext,
    template: &TemplateRecord,
    action: Action,
) -> ApiResult<()> {
    let mut resolved = Authz::new(pool.clone())
        .resolve_user(auth.user.id, auth.user.role == Role::Owner)
        .await
        .map_err(|error| error.into_api_error())?;
    // Intersect the resolved role/owner-floor decision with the credential's
    // resource allow-list before either the requested action or the read
    // fallback is evaluated. A creator or site owner must not bypass a PAT's
    // resource restriction.
    resolved.actor.scope = auth.authorization_scope();
    resolved.grants.push(crate::authorization::Grant::allow(
        crate::authorization::Level::User,
        resources::TEMPLATE,
        "*",
        None,
    ));
    let resource = template_resource(template);
    if evaluate(&resolved.actor, &resolved.grants, action, &resource).is_allow() {
        return Ok(());
    }
    if action != Action::Read
        && evaluate(&resolved.actor, &resolved.grants, Action::Read, &resource).is_allow()
    {
        return Err(ApiError::from(Error::forbidden(
            "You do not have permission to update this template.",
        )));
    }
    Err(not_found())
}

async fn resolve_store(
    extension: Option<Extension<TemplateStoreHandle>>,
    pool: &PgPool,
) -> TemplateStoreHandle {
    match extension {
        Some(Extension(handle)) => handle,
        None => std::sync::Arc::new(SqlTemplateStore::new(pool.clone())),
    }
}

/// Same rule the catalog applies to template names ([`handlers`] create).
fn is_valid_resource_name(name: &str) -> bool {
    (2..=64).contains(&name.len())
        && name.starts_with(|c: char| c.is_ascii_lowercase() || c.is_ascii_digit())
        && name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_')
        && !name.ends_with(['-', '_'])
}

async fn update_template(
    State(state): State<AppState>,
    auth: AuthContext,
    parts: axum::http::request::Parts,
    extension: Option<Extension<TemplateStoreHandle>>,
    Path(raw_id): Path<String>,
    body: Result<Json<UpdateTemplateRequest>, axum::extract::rejection::JsonRejection>,
) -> ApiResult<Json<TemplateRecord>> {
    let Json(body) = body.map_err(|error| body_error(error, "template update"))?;
    let pool = state
        .db
        .clone()
        .ok_or_else(|| unavailable("Template lifecycle requires a database connection."))?;
    auth.require_scope(SCOPE_TEMPLATE_MANAGE)?;
    let store = resolve_store(extension, &pool).await;
    let before = store
        .template(parse_path_id(&raw_id)?)
        .await
        .map_err(store_error)?
        .ok_or_else(not_found)?;
    authorize_template(&pool, &auth, &before, Action::Update).await?;

    // `require_active_version` is deliberately NOT in the OpenAPI write
    // contract (the DTO hides it via `schema(ignore)`): this deployment
    // enforces no build-time active-version mode, so the field is refused
    // explicitly — 400 naming it, never a silent accept. Pinned by
    // `require_active_version_is_an_explicit_unsupported_field`.
    if body.require_active_version.is_some() {
        return Err(ApiError::from(
            Error::validation("require_active_version is not supported by this deployment")
                .with_validation("require_active_version", "unsupported field"),
        ));
    }

    let mut fields = 0usize;
    let mut patch = TemplatePatch::default();
    if let Some(name) = body.name.as_deref() {
        if !is_valid_resource_name(name) {
            return Err(ApiError::from(
                Error::validation(
                    "name must be 2-64 characters, lowercase alphanumerics, '-' or '_'",
                )
                .with_validation("name", "lowercase alphanumeric with '-' or '_' separators"),
            ));
        }
        patch.name = Some(name.to_owned());
        fields += 1;
    }
    if let Some(display_name) = body.display_name {
        patch.display_name = Some(display_name);
        fields += 1;
    }
    if let Some(description) = body.description {
        patch.description = Some(description);
        fields += 1;
    }
    if let Some(icon) = body.icon {
        patch.icon = Some(icon);
        fields += 1;
    }
    if let Some(default_ttl_ms) = body.default_ttl_ms {
        if default_ttl_ms < 0 {
            return Err(ApiError::from(
                Error::validation("default_ttl_ms must not be negative")
                    .with_validation("default_ttl_ms", "must not be negative"),
            ));
        }
        patch.default_ttl_ms = Some(default_ttl_ms);
        fields += 1;
    }
    if let Some(autostop_warn_ms) = body.autostop_warn_ms {
        if autostop_warn_ms < 0 {
            return Err(ApiError::from(
                Error::validation("autostop_warn_ms must not be negative")
                    .with_validation("autostop_warn_ms", "must not be negative"),
            ));
        }
        patch.autostop_warn_ms = Some(autostop_warn_ms);
        fields += 1;
    }
    // Lifecycle-policy timing columns share one rule: a present key must be
    // non-negative (zero is the explicit disabled value), an absent key is
    // "leave unchanged". i64 overflow never reaches here — serde refuses it.
    if let Some(failure_ttl_ms) = body.failure_ttl_ms {
        if failure_ttl_ms < 0 {
            return Err(ApiError::from(
                Error::validation("failure_ttl_ms must not be negative")
                    .with_validation("failure_ttl_ms", "must not be negative"),
            ));
        }
        patch.failure_ttl_ms = Some(failure_ttl_ms);
        fields += 1;
    }
    if let Some(dormant_after_ms) = body.dormant_after_ms {
        if dormant_after_ms < 0 {
            return Err(ApiError::from(
                Error::validation("dormant_after_ms must not be negative")
                    .with_validation("dormant_after_ms", "must not be negative"),
            ));
        }
        patch.dormant_after_ms = Some(dormant_after_ms);
        fields += 1;
    }
    if let Some(auto_delete_when_dormant_ms) = body.auto_delete_when_dormant_ms {
        if auto_delete_when_dormant_ms < 0 {
            return Err(ApiError::from(
                Error::validation("auto_delete_when_dormant_ms must not be negative")
                    .with_validation("auto_delete_when_dormant_ms", "must not be negative"),
            ));
        }
        patch.auto_delete_when_dormant_ms = Some(auto_delete_when_dormant_ms);
        fields += 1;
    }
    if let Some(activity_bump_ms) = body.activity_bump_ms {
        if activity_bump_ms < 0 {
            return Err(ApiError::from(
                Error::validation("activity_bump_ms must not be negative")
                    .with_validation("activity_bump_ms", "must not be negative"),
            ));
        }
        patch.activity_bump_ms = Some(activity_bump_ms);
        fields += 1;
    }
    if let Some(allow_user_cancel_jobs) = body.allow_user_cancel_jobs {
        patch.allow_user_cancel_jobs = Some(allow_user_cancel_jobs);
        fields += 1;
    }
    if let Some(browser_only) = body.browser_only {
        patch.browser_only = Some(browser_only);
        fields += 1;
    }
    if let Some(reason) = body.deprecation_message {
        patch.deprecated_reason = Some(reason);
        fields += 1;
    }
    if let Some(allow_renames) = body.allow_renames {
        patch.allow_renames = Some(allow_renames);
        fields += 1;
    }
    if let Some(level) = body.max_port_share_level {
        if level == libredev_types::apps::AppSharingLevel::Unknown {
            return Err(ApiError::from(
                Error::validation("invalid maximum port sharing level").with_validation(
                    "max_port_share_level",
                    "expected owner, organization, authenticated, or public",
                ),
            ));
        }
        patch.max_port_share_level = Some(level);
        fields += 1;
    }
    if fields == 0 {
        return Err(ApiError::from(
            Error::validation("at least one template field is required").with_validation(
                "name",
                "provide name, display_name, description, icon, default_ttl_ms, deprecation_message, allow_renames, max_port_share_level, failure_ttl_ms, dormant_after_ms, auto_delete_when_dormant_ms, activity_bump_ms, allow_user_cancel_jobs, or browser_only",
            ),
        ));
    }

    // Durable stores run the mutation and its audit row on one transaction
    // so no crash window can split them; in-memory test assemblies keep the
    // standalone mutation-then-audit posture.
    let after = if let Some(db) = store.conn() {
        let mut tx = db
            .begin()
            .await
            .map_err(|error| store_error(unknown_begin(error)))?;
        let outcome = store
            .update_template_tx(&mut tx, before.id, &patch)
            .await
            .map_err(store_error)?;
        let after = match outcome {
            UpdateTemplateOutcome::Applied(template) => template,
            UpdateTemplateOutcome::NotFound => return Err(not_found()),
            UpdateTemplateOutcome::NameTaken => return Err(name_taken_error(&patch)),
            UpdateTemplateOutcome::RenameDisabled => return Err(rename_disabled_error()),
        };
        let event = update_event(&parts, &auth, &before, &after);
        crate::users::record_audit_tx(&state.audit, &mut tx, &event).await?;
        tx.commit()
            .await
            .map_err(|error| store_error(unknown_begin(error)))?;
        after
    } else {
        let outcome = store
            .update_template(before.id, &patch)
            .await
            .map_err(store_error)?;
        let after = match outcome {
            UpdateTemplateOutcome::Applied(template) => template,
            UpdateTemplateOutcome::NotFound => return Err(not_found()),
            UpdateTemplateOutcome::NameTaken => return Err(name_taken_error(&patch)),
            UpdateTemplateOutcome::RenameDisabled => return Err(rename_disabled_error()),
        };
        let event = update_event(&parts, &auth, &before, &after);
        crate::users::record_audit(&state.audit, &event).await?;
        after
    };
    // A newly applied non-empty deprecation reason fans out to the owners of
    // live workspaces once the metadata transaction has committed. The
    // transition test is the trigger (clearing, or a patch that left the
    // reason untouched, never fires); preference and pause gates run per
    // owner and the once-per-day ledger keeps retries idempotent.
    if !after.deprecated_reason.is_empty() && before.deprecated_reason != after.deprecated_reason {
        crate::notify::service::record_template_deprecated(&pool, after.id, &after.name).await;
    }
    Ok(Json(*after))
}

/// Map a sqlx transaction lifecycle failure onto the store's internal error.
fn unknown_begin(error: sqlx::Error) -> StoreError {
    StoreError::Internal(format!("template lifecycle transaction failed: {error}"))
}

fn name_taken_error(patch: &TemplatePatch) -> ApiError {
    ApiError::from(Error::conflict(format!(
        "a template named '{}' already exists in this organization",
        patch.name.as_deref().unwrap_or_default()
    )))
}

fn rename_disabled_error() -> ApiError {
    ApiError::from(
        Error::conflict("this template does not allow renames; set allow_renames to true first")
            .with_detail(
                "Renaming breaks workspace links; enable renames on this template if you are sure.",
            ),
    )
}

/// Add the template lifecycle-policy changes explicitly (TTL, autostop
/// reminder lead, failed-build cleanup grace, dormancy window, dormant
/// auto-delete delay, activity bump, running-job cancellation flag). The
/// shared audit field registry is intentionally left unchanged; lifecycle
/// snapshots already carry these fields, and this keeps the audit trail
/// complete without broadening that registry for every resource type.
pub(crate) fn with_template_ttl_diff(
    mut event: AuditEvent,
    before: Option<&TemplateRecord>,
    after: &TemplateRecord,
) -> AuditEvent {
    fn insert<T>(
        event: &mut AuditEvent,
        field: &str,
        before: Option<&TemplateRecord>,
        after_value: T,
        read: fn(&TemplateRecord) -> T,
    ) where
        T: serde::Serialize + PartialEq,
    {
        let old = before.map(read);
        if old.as_ref() != Some(&after_value) {
            event.diff.insert(
                field.to_owned(),
                AuditDiffField {
                    old: old.map(|value| json!(value)),
                    new: Some(json!(after_value)),
                    secret: false,
                },
            );
        }
    }
    insert(&mut event, "default_ttl_ms", before, after.default_ttl_ms, |t| t.default_ttl_ms);
    insert(&mut event, "autostop_warn_ms", before, after.autostop_warn_ms, |t| t.autostop_warn_ms);
    insert(&mut event, "failure_ttl_ms", before, after.failure_ttl_ms, |t| t.failure_ttl_ms);
    insert(&mut event, "dormant_after_ms", before, after.dormant_after_ms, |t| t.dormant_after_ms);
    insert(
        &mut event,
        "auto_delete_when_dormant_ms",
        before,
        after.auto_delete_when_dormant_ms,
        |t| t.auto_delete_when_dormant_ms,
    );
    insert(&mut event, "activity_bump_ms", before, after.activity_bump_ms, |t| t.activity_bump_ms);
    insert(
        &mut event,
        "allow_user_cancel_jobs",
        before,
        after.allow_user_cancel_jobs,
        |t| t.allow_user_cancel_jobs,
    );
    insert(&mut event, "browser_only", before, after.browser_only, |t| t.browser_only);
    event
}

fn update_event(
    parts: &axum::http::request::Parts,
    auth: &AuthContext,
    before: &TemplateRecord,
    after: &TemplateRecord,
) -> AuditEvent {
    let event = AuditEvent::from_auth(
        parts,
        auth,
        AuditAction::Write,
        AuditResource::new(AuditResourceType::Template, after.id.to_string())
            .with_target(after.name.clone()),
    )
    .with_organization(after.organization_id)
    .with_optional_diff(Some(&snapshot(before)), Some(&snapshot(after)));
    with_template_ttl_diff(event, Some(before), after)
}

async fn delete_template(
    State(state): State<AppState>,
    auth: AuthContext,
    parts: axum::http::request::Parts,
    extension: Option<Extension<TemplateStoreHandle>>,
    Query(query): Query<DeleteTemplateQuery>,
    Path(raw_id): Path<String>,
) -> ApiResult<Response> {
    let pool = state
        .db
        .clone()
        .ok_or_else(|| unavailable("Template lifecycle requires a database connection."))?;
    auth.require_scope(SCOPE_TEMPLATE_MANAGE)?;
    let store = resolve_store(extension, &pool).await;
    let template = store
        .template(parse_path_id(&raw_id)?)
        .await
        .map_err(store_error)?
        .ok_or_else(not_found)?;
    authorize_template(&pool, &auth, &template, Action::Delete).await?;

    if !query.force {
        let workspaces = store
            .template_workspaces(template.id)
            .await
            .map_err(store_error)?;
        if !workspaces.is_empty() {
            return Err(delete_conflict(&template.name, &workspaces));
        }
    }

    // Same single-transaction posture as the metadata PATCH above.
    if let Some(db) = store.conn() {
        let mut tx = db
            .begin()
            .await
            .map_err(|error| store_error(unknown_begin(error)))?;
        if !store
            .delete_template_tx(&mut tx, template.id)
            .await
            .map_err(store_error)?
        {
            return Err(not_found());
        }
        let event = delete_event(&parts, &auth, &template);
        crate::users::record_audit_tx(&state.audit, &mut tx, &event).await?;
        tx.commit()
            .await
            .map_err(|error| store_error(unknown_begin(error)))?;
    } else {
        if !store
            .delete_template(template.id)
            .await
            .map_err(store_error)?
        {
            return Err(not_found());
        }
        crate::users::record_audit(&state.audit, &delete_event(&parts, &auth, &template)).await?;
    }
    Ok(StatusCode::NO_CONTENT.into_response())
}

fn delete_event(
    parts: &axum::http::request::Parts,
    auth: &AuthContext,
    template: &TemplateRecord,
) -> AuditEvent {
    AuditEvent::from_auth(
        parts,
        auth,
        AuditAction::Delete,
        AuditResource::new(AuditResourceType::Template, template.id.to_string())
            .with_target(template.name.clone()),
    )
    .with_organization(template.organization_id)
    .with_diff(
        &json!({ "name": template.name }),
        &json!({ "deleted": true }),
    )
}

/// `409` listing the consuming workspaces so agents can decide to force.
fn delete_conflict(name: &str, workspaces: &[WorkspaceUsage]) -> ApiError {
    let names = workspaces
        .iter()
        .take(REPORTED_WORKSPACES)
        .map(|workspace| workspace.name.as_str())
        .collect::<Vec<_>>()
        .join(", ");
    let tail = if workspaces.len() > REPORTED_WORKSPACES {
        format!(" and {} more", workspaces.len() - REPORTED_WORKSPACES)
    } else {
        String::new()
    };
    ApiError::from(
        Error::conflict(format!(
            "template {name} has {} active workspace{} ({names}{tail}); delete them first or repeat with force",
            workspaces.len(),
            if workspaces.len() == 1 { "" } else { "s" }
        ))
        .with_detail("Existing workspaces keep their pinned versions; force deletes only the template itself."),
    )
}

async fn set_version_archived(
    State(state): State<AppState>,
    auth: AuthContext,
    parts: axum::http::request::Parts,
    extension: Option<Extension<TemplateStoreHandle>>,
    Path((raw_template, raw_version)): Path<(String, String)>,
    body: Result<Json<SetVersionArchivedRequest>, axum::extract::rejection::JsonRejection>,
) -> ApiResult<Json<VersionRecord>> {
    let Json(body) = body.map_err(|error| body_error(error, "version archive"))?;
    let pool = state
        .db
        .clone()
        .ok_or_else(|| unavailable("Template lifecycle requires a database connection."))?;
    auth.require_scope(SCOPE_TEMPLATE_MANAGE)?;
    let store = resolve_store(extension, &pool).await;
    let template = store
        .template(parse_path_id(&raw_template)?)
        .await
        .map_err(store_error)?
        .ok_or_else(not_found)?;
    authorize_template(&pool, &auth, &template, Action::Update).await?;
    let before = store
        .version(template.id, parse_path_id(&raw_version)?)
        .await
        .map_err(store_error)?
        .ok_or_else(not_found)?;

    // Same single-transaction posture as the metadata PATCH above.
    let after = if let Some(db) = store.conn() {
        let mut tx = db
            .begin()
            .await
            .map_err(|error| store_error(unknown_begin(error)))?;
        let after = map_archived(
            store
                .set_version_archived_tx(&mut tx, template.id, before.id, body.archived)
                .await
                .map_err(store_error)?,
            &template,
            &before,
        )?;
        let event = archive_event(&parts, &auth, &template, &before, &after);
        crate::users::record_audit_tx(&state.audit, &mut tx, &event).await?;
        tx.commit()
            .await
            .map_err(|error| store_error(unknown_begin(error)))?;
        after
    } else {
        let after = map_archived(
            store
                .set_version_archived(template.id, before.id, body.archived)
                .await
                .map_err(store_error)?,
            &template,
            &before,
        )?;
        let event = archive_event(&parts, &auth, &template, &before, &after);
        crate::users::record_audit(&state.audit, &event).await?;
        after
    };
    Ok(Json(*after))
}

fn map_archived(
    outcome: SetArchivedOutcome,
    template: &TemplateRecord,
    before: &VersionRecord,
) -> Result<Box<VersionRecord>, ApiError> {
    match outcome {
        SetArchivedOutcome::Applied(version) => Ok(version),
        SetArchivedOutcome::NotFound => Err(not_found()),
        SetArchivedOutcome::ActiveVersion => Err(ApiError::from(
            Error::conflict(format!(
                "version {} is the active version of template {}; promote another version before archiving it",
                before.name, template.name
            ))
            .with_detail("New workspaces start from the active version; it cannot be archived while active."),
        )),
    }
}

/// `POST /templates/{id}/versions/cleanup`: the server-enforced bulk
/// archive. The eligibility selection (unarchived, not the active version,
/// no live workspace whose NEWEST build pins the version, optionally failed
/// imports only) lives entirely in the store transaction; the body can only
/// narrow it via `failed_only`, never widen or name versions. Every changed
/// version gets its own audit event on the same transaction, so a failure
/// rolls the whole sweep back and an idempotent replay commits nothing.
async fn cleanup_template_versions(
    State(state): State<AppState>,
    auth: AuthContext,
    parts: axum::http::request::Parts,
    extension: Option<Extension<TemplateStoreHandle>>,
    Path(raw_template): Path<String>,
    body: Result<Json<CleanupVersionsRequest>, axum::extract::rejection::JsonRejection>,
) -> ApiResult<Json<CleanupVersionsResponse>> {
    let Json(body) = body.map_err(|error| body_error(error, "version cleanup"))?;
    let pool = state
        .db
        .clone()
        .ok_or_else(|| unavailable("Template lifecycle requires a database connection."))?;
    auth.require_scope(SCOPE_TEMPLATE_MANAGE)?;
    let store = resolve_store(extension, &pool).await;
    let template = store
        .template(parse_path_id(&raw_template)?)
        .await
        .map_err(store_error)?
        .ok_or_else(not_found)?;
    authorize_template(&pool, &auth, &template, Action::Update).await?;

    // Same single-transaction posture as the metadata PATCH above, scaled
    // to N mutations: selection, archives, and audits share one commit.
    let archived = if let Some(db) = store.conn() {
        let mut tx = db
            .begin()
            .await
            .map_err(|error| store_error(unknown_begin(error)))?;
        let CleanupVersionsOutcome::Applied { archived } = store
            .cleanup_versions_tx(&mut tx, template.id, body.failed_only)
            .await
            .map_err(store_error)?
        else {
            return Err(not_found());
        };
        for event in cleanup_events(&parts, &auth, &template, &archived) {
            crate::users::record_audit_tx(&state.audit, &mut tx, &event).await?;
        }
        tx.commit()
            .await
            .map_err(|error| store_error(unknown_begin(error)))?;
        archived
    } else {
        let CleanupVersionsOutcome::Applied { archived } = store
            .cleanup_versions(template.id, body.failed_only)
            .await
            .map_err(store_error)?
        else {
            return Err(not_found());
        };
        for event in cleanup_events(&parts, &auth, &template, &archived) {
            crate::users::record_audit(&state.audit, &event).await?;
        }
        archived
    };
    Ok(Json(CleanupVersionsResponse {
        archived_version_ids: archived.iter().map(|version| version.id).collect(),
    }))
}

/// One write event per changed version, identical in shape to the single
/// archive event. The before snapshot is exact without a re-read: the
/// selection predicate admits only `archived = FALSE` rows, and
/// [`version_snapshot`] projects nothing the sweep cannot not have changed.
fn cleanup_events(
    parts: &axum::http::request::Parts,
    auth: &AuthContext,
    template: &TemplateRecord,
    archived: &[VersionRecord],
) -> Vec<AuditEvent> {
    archived
        .iter()
        .map(|after| {
            let before = VersionRecord {
                archived: false,
                ..after.clone()
            };
            archive_event(parts, auth, template, &before, after)
        })
        .collect()
}

fn archive_event(
    parts: &axum::http::request::Parts,
    auth: &AuthContext,
    template: &TemplateRecord,
    before: &VersionRecord,
    after: &VersionRecord,
) -> AuditEvent {
    AuditEvent::from_auth(
        parts,
        auth,
        AuditAction::Write,
        AuditResource::new(AuditResourceType::TemplateVersion, after.id.to_string())
            .with_target(format!("{}/{}", template.name, after.name)),
    )
    .with_organization(template.organization_id)
    .with_optional_diff(
        Some(&version_snapshot(before)),
        Some(&version_snapshot(after)),
    )
}

/// `json!` snapshot of a template row for audit diffs.
pub(crate) fn snapshot(template: &TemplateRecord) -> Value {
    json!({
        "name": template.name,
        "display_name": template.display_name,
        "description": template.description,
        "icon": template.icon,
        "default_ttl_ms": template.default_ttl_ms,
        "autostop_warn_ms": template.autostop_warn_ms,
        "failure_ttl_ms": template.failure_ttl_ms,
        "dormant_after_ms": template.dormant_after_ms,
        "auto_delete_when_dormant_ms": template.auto_delete_when_dormant_ms,
        "activity_bump_ms": template.activity_bump_ms,
        "allow_user_cancel_jobs": template.allow_user_cancel_jobs,
        "browser_only": template.browser_only,
        "deprecated_reason": template.deprecated_reason,
        "allow_renames": template.allow_renames,
        "max_port_share_level": template.max_port_share_level,
        "active_version_id": template.active_version_id.map(|id| id.to_string()),
    })
}

pub(crate) fn version_snapshot(version: &VersionRecord) -> Value {
    json!({
        "name": version.name,
        "archived": version.archived,
        "message": version.message,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resource_name_rule_matches_the_catalog() {
        assert!(is_valid_resource_name("docker"));
        assert!(is_valid_resource_name("go-2024"));
        assert!(!is_valid_resource_name("a"));
        assert!(!is_valid_resource_name("Docker"));
        assert!(!is_valid_resource_name("docker!"));
        assert!(!is_valid_resource_name("-docker"));
        assert!(!is_valid_resource_name("docker-"));
    }

    #[test]
    fn delete_conflict_lists_up_to_the_reported_cap() {
        let usage = |name: &str| WorkspaceUsage {
            id: Uuid::now_v7(),
            name: name.to_owned(),
            owner_id: Uuid::now_v7(),
            version_id: None,
        };
        let one = vec![usage("alpha")];
        let error = delete_conflict("docker", &one);
        assert_eq!(error.status(), StatusCode::CONFLICT);
        assert!(error.error.message().contains("(alpha)"));

        let many: Vec<WorkspaceUsage> = (0..7).map(|i| usage(&format!("ws-{i}"))).collect();
        let error = delete_conflict("docker", &many);
        let message = error.error.message();
        assert!(message.contains("7 active workspaces"));
        assert!(message.contains("ws-0"));
        assert!(message.contains("and 2 more"));
        assert!(!message.contains("ws-6"));
    }
}
