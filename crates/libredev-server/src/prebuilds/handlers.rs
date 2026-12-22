//! HTTP surface: admin pool CRUD under the template tree, the active
//! version's preset enumeration (`GET /templates/{template_id}/presets`),
//! and the `POST /workspaces/claim-prebuild` endpoint.
//!
//! Authorization mirrors the templates lane's write gate for the admin
//! routes (manage scope + organization membership, site owners bypass) and
//! the workspaces create gate for the claim route (`workspace:create`
//! scope). Org isolation is structural: pools resolve through their
//! template's organization and claims only consider pools in organizations
//! the caller belongs to.

use axum::Json;
use axum::Router;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::routing::{delete, get, post};
use uuid::Uuid;

use libredev_types::templates::{
    BuildParameter, PrebuildPool, PrebuildPoolStatus, TemplatePreset, UpsertPrebuildPool,
};
use libredev_types::workspaces::ClaimPrebuildRequest;

use crate::authn::AuthContext;
use crate::authn::store::Role;
use crate::workspaces::WorkspaceService;
use crate::workspaces::store::is_org_member;
use crate::{ApiError, AppState};

use super::claim::{ClaimRequest, Claimed, try_claim};
use super::cron::{CronSpec, timezone_shape_ok};
use super::store;
use super::{HARD_FAILURE_LIMIT, member_state};

/// Token scope every pool write requires, matching the templates lane.
const SCOPE_TEMPLATE_MANAGE: &str = "template:manage";
/// Token scope the claim endpoint requires, matching the workspace create
/// path (a claim *is* a create that finds a warm member).
const SCOPE_WORKSPACE_CREATE: &str = "workspace:create";

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/workspaces/claim-prebuild", post(claim_prebuild))
        .route("/templates/{template_id}/presets", get(list_presets))
        .route(
            "/templates/{template_id}/prebuild-pools",
            get(list_pools).put(put_pool),
        )
        .route(
            "/templates/{template_id}/prebuild-pools/status",
            get(pool_statuses),
        )
        .route(
            "/templates/{template_id}/prebuild-pools/{pool_id}",
            delete(delete_pool),
        )
}

// ---------------------------------------------------------------------------
// Plumbing
// ---------------------------------------------------------------------------

fn not_found() -> ApiError {
    ApiError::from(libredev_common::Error::not_found())
}

fn unavailable() -> ApiError {
    ApiError::from(libredev_common::Error::unavailable(
        "The prebuilds API requires a database connection.",
    ))
}

fn parse_path_id(raw: &str) -> Result<Uuid, ApiError> {
    Uuid::parse_str(raw).map_err(|_| not_found())
}

/// Load the template and enforce the pool-manage gate: manage scope, then
/// organization membership (site owners bypass). Existence of templates
/// outside the caller's organization is not disclosed.
async fn managed_template(
    state: &AppState,
    auth: &AuthContext,
    template_id: Uuid,
) -> Result<store::TemplateTarget, ApiError> {
    let db = state.db.as_ref().ok_or_else(unavailable)?;
    let template = store::load_template(db, template_id)
        .await
        .map_err(ApiError::from)?
        .ok_or_else(not_found)?;
    auth.require_scope(SCOPE_TEMPLATE_MANAGE)?;
    if auth.user.role == Role::Owner
        || is_org_member(db, auth.user.id, template.organization_id)
            .await
            .map_err(ApiError::from)?
    {
        return Ok(template);
    }
    Err(ApiError::from(libredev_common::Error::forbidden(
        "You do not belong to this template's organization.",
    )))
}

/// Load the template and enforce the templates lane's read gate
/// (`templates::handlers::visible_template`): site owners see everything,
/// organization members see their templates, and everyone else gets a 404
/// so existence outside the caller's organization is never disclosed.
/// Reads carry no token-scope requirement, exactly like sibling template
/// GETs.
async fn readable_template(
    state: &AppState,
    auth: &AuthContext,
    template_id: Uuid,
) -> Result<store::TemplateTarget, ApiError> {
    let db = state.db.as_ref().ok_or_else(unavailable)?;
    let template = store::load_template(db, template_id)
        .await
        .map_err(ApiError::from)?
        .ok_or_else(not_found)?;
    if auth.user.role == Role::Owner
        || is_org_member(db, auth.user.id, template.organization_id)
            .await
            .map_err(ApiError::from)?
    {
        return Ok(template);
    }
    Err(not_found())
}

fn pool_dto(record: &store::PoolRecord) -> PrebuildPool {
    PrebuildPool {
        id: record.id,
        template_id: record.template_id,
        preset_id: record.preset_id,
        min_ready: record.min_ready,
        max_ready: record.max_ready,
        schedule_cron: (!record.schedule_cron.is_empty()).then(|| record.schedule_cron.clone()),
        schedule_timezone: Some(record.schedule_timezone.clone()),
        created_at: record.created_at,
        updated_at: record.updated_at,
    }
}

// ---------------------------------------------------------------------------
// Pool CRUD (admin)
// ---------------------------------------------------------------------------

async fn list_pools(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(template_id): Path<String>,
) -> Result<Json<Vec<PrebuildPool>>, ApiError> {
    let template_id = parse_path_id(&template_id)?;
    let template = managed_template(&state, &auth, template_id).await?;
    let db = state.db.as_ref().ok_or_else(unavailable)?;
    let records = store::list_pools_for_template(db, template.id)
        .await
        .map_err(ApiError::from)?;
    Ok(Json(records.iter().map(pool_dto).collect()))
}

/// Query/verification view of pool health. One entry per pool; the
/// reconciler owns `status`, admins own the desired counts.
async fn pool_statuses(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(template_id): Path<String>,
) -> Result<Json<Vec<PrebuildPoolStatus>>, ApiError> {
    let template_id = parse_path_id(&template_id)?;
    let template = managed_template(&state, &auth, template_id).await?;
    let db = state.db.as_ref().ok_or_else(unavailable)?;
    let records = store::list_pools_for_template(db, template.id)
        .await
        .map_err(ApiError::from)?;
    let now = chrono::Utc::now();
    let mut views = Vec::with_capacity(records.len());
    for record in &records {
        let counts = store::pool_counts(db, record.id)
            .await
            .map_err(ApiError::from)?;
        let in_window = record.schedule_cron.is_empty()
            || CronSpec::parse(&record.schedule_cron).map_or(true, |spec| spec.matches(now));
        views.push(PrebuildPoolStatus {
            pool_id: record.id,
            preset_id: record.preset_id,
            preset_name: record.preset_name.clone(),
            status: record.status.clone(),
            failure_count: record.failure_count,
            last_failure_at: record.last_failure_at,
            hard_failure_limit: HARD_FAILURE_LIMIT,
            desired_instances: record.min_ready,
            in_window,
            ready_count: counts.ready,
            building_count: counts.building,
            claimed_count: counts.claimed_total,
            last_success_at: counts.last_success_at,
        });
    }
    Ok(Json(views))
}

async fn put_pool(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(template_id): Path<String>,
    Json(request): Json<UpsertPrebuildPool>,
) -> Result<(StatusCode, Json<PrebuildPool>), ApiError> {
    let template_id = parse_path_id(&template_id)?;
    let template = managed_template(&state, &auth, template_id).await?;
    let db = state.db.as_ref().ok_or_else(unavailable)?;

    if request.min_ready < 0 {
        return Err(ApiError::from(
            libredev_common::Error::validation("min_ready must not be negative.")
                .with_validation("min_ready", "min_ready must not be negative"),
        ));
    }
    if request.max_ready < request.min_ready {
        return Err(ApiError::from(
            libredev_common::Error::validation("max_ready must be at least min_ready.")
                .with_validation("max_ready", "max_ready must be at least min_ready"),
        ));
    }
    let cron = request.schedule_cron.clone().unwrap_or_default();
    if !cron.is_empty() {
        CronSpec::parse(&cron).map_err(|error| {
            ApiError::from(
                libredev_common::Error::validation(error.0)
                    .with_validation("schedule_cron", "invalid schedule"),
            )
        })?;
    }
    let timezone = request
        .schedule_timezone
        .clone()
        .filter(|zone| !zone.is_empty())
        .unwrap_or_else(|| "UTC".to_owned());
    if !timezone_shape_ok(&timezone) {
        return Err(ApiError::from(
            libredev_common::Error::validation(
                "schedule_timezone must be an IANA timezone name (e.g. UTC, Europe/Amsterdam).",
            )
            .with_validation("schedule_timezone", "invalid timezone"),
        ));
    }
    // Pool writes target presets of the active version: that version is
    // what the reconciler builds, so a pool anywhere else could never fill.
    let active_version = template.active_version_id.ok_or_else(|| {
        ApiError::from(
            libredev_common::Error::conflict(
                "The template has no active version to attach prebuilds to.",
            )
            .with_validation("template_id", "template has no active version"),
        )
    })?;
    let preset_ids = store::active_version_presets(db, active_version)
        .await
        .map_err(ApiError::from)?;
    if !preset_ids.contains(&request.preset_id) {
        return Err(ApiError::from(
            libredev_common::Error::validation(
                "Preset is not a preset of the template's active version.",
            )
            .with_validation("preset_id", "not a preset of the active version"),
        ));
    }

    let mut tx = db
        .begin()
        .await
        .map_err(|error| ApiError::from(store::db_err("begin prebuild pool transaction", error)))?;
    let record = store::upsert_pool_tx(
        &mut tx,
        Uuid::now_v7(),
        template.organization_id,
        template.id,
        request.preset_id,
        request.min_ready,
        request.max_ready,
        &cron,
        &timezone,
    )
    .await
    .map_err(ApiError::from)?;
    let mut event = store::pool_event(
        crate::audit::event::AuditAction::Write,
        record.id,
        template.organization_id,
        "prebuild pool configured",
        serde_json::json!({
            "kind": "prebuild_pool_write",
            "preset_id": request.preset_id.to_string(),
            "min_ready": request.min_ready,
            "max_ready": request.max_ready,
        }),
    );
    event.user_id = Some(auth.user.id);
    store::insert_event_tx(&mut tx, &event)
        .await
        .map_err(ApiError::from)?;
    tx.commit().await.map_err(|error| {
        ApiError::from(store::db_err("commit prebuild pool transaction", error))
    })?;
    Ok((StatusCode::OK, Json(pool_dto(&record))))
}

async fn delete_pool(
    State(state): State<AppState>,
    auth: AuthContext,
    Path((template_id, pool_id)): Path<(String, String)>,
) -> Result<StatusCode, ApiError> {
    let template_id = parse_path_id(&template_id)?;
    let pool_id = parse_path_id(&pool_id)?;
    let template = managed_template(&state, &auth, template_id).await?;
    let db = state.db.as_ref().ok_or_else(unavailable)?;
    let record = store::get_pool_by_id(db, pool_id)
        .await
        .map_err(ApiError::from)?
        .filter(|pool| pool.template_id == template.id)
        .ok_or_else(not_found)?;

    let access_url = state
        .config
        .access_url
        .as_ref()
        .map_or_else(String::new, std::string::ToString::to_string);
    let mut tx = db
        .begin()
        .await
        .map_err(|error| ApiError::from(store::db_err("begin prebuild pool transaction", error)))?;
    // Retire live members through the delete-build path (claimed workspaces
    // belong to users now and are never touched), then drop the pool row.
    let target = store::pool_delete_target_tx(&mut tx, &record)
        .await
        .map_err(ApiError::from)?;
    let members = store::list_members_tx(&mut tx, pool_id)
        .await
        .map_err(ApiError::from)?;
    let mut retired = 0usize;
    for member in members.iter().filter(|member| {
        member.state != member_state::CLAIMED && member.state != member_state::DISCARDED
    }) {
        store::discard_member_tx(&mut tx, member.member_id)
            .await
            .map_err(ApiError::from)?;
        store::delete_member_workspace_tx(&mut tx, &target, member.workspace_id, &access_url)
            .await
            .map_err(ApiError::from)?;
        retired += 1;
    }
    store::soft_delete_pool_tx(&mut tx, pool_id)
        .await
        .map_err(ApiError::from)?;
    let mut event = store::pool_event(
        crate::audit::event::AuditAction::Delete,
        pool_id,
        record.organization_id,
        "prebuild pool deleted",
        serde_json::json!({ "kind": "prebuild_pool_delete", "members_retired": retired }),
    );
    event.user_id = Some(auth.user.id);
    store::insert_event_tx(&mut tx, &event)
        .await
        .map_err(ApiError::from)?;
    tx.commit().await.map_err(|error| {
        ApiError::from(store::db_err("commit prebuild pool transaction", error))
    })?;
    Ok(StatusCode::NO_CONTENT)
}

// ---------------------------------------------------------------------------
// Preset enumeration
// ---------------------------------------------------------------------------

fn preset_dto(record: &store::PresetRecord) -> TemplatePreset {
    TemplatePreset {
        id: record.id,
        template_version_id: record.template_version_id,
        name: record.name.clone(),
        description: record.description.clone(),
        icon: record.icon.clone(),
        is_default: record.is_default,
        default_values: record
            .parameters
            .iter()
            .map(|(name, value)| BuildParameter {
                name: name.clone(),
                value: value.clone(),
            })
            .collect(),
        created_at: record.created_at,
        // `template_presets` carries no updated_at column; preset rows are
        // created immutable, so both timestamps report the creation time.
        updated_at: record.created_at,
    }
}

/// `GET /templates/{template_id}/presets`: the parameter presets of the
/// template's active version (the version the create form offers). A
/// template without an active version, or whose active version carries no
/// presets, answers with the empty array: unlike a pool write there is
/// nothing to conflict about on a read.
async fn list_presets(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(template_id): Path<String>,
) -> Result<Json<Vec<TemplatePreset>>, ApiError> {
    let template_id = parse_path_id(&template_id)?;
    let template = readable_template(&state, &auth, template_id).await?;
    let db = state.db.as_ref().ok_or_else(unavailable)?;
    let Some(active_version) = template.active_version_id else {
        return Ok(Json(Vec::new()));
    };
    let records = store::list_presets_for_version(db, active_version)
        .await
        .map_err(ApiError::from)?;
    Ok(Json(records.iter().map(preset_dto).collect()))
}

// ---------------------------------------------------------------------------
// Claim
// ---------------------------------------------------------------------------

/// `POST /workspaces/claim-prebuild`: claim a warm member if one matches,
/// otherwise create the workspace cold (the reference's create-or-claim
/// semantics on a dedicated path). A cold create on this endpoint never
/// carries `template_version_id`, autostart, or ttl overrides; callers who
/// need those use `POST /workspaces`.
async fn claim_prebuild(
    State(state): State<AppState>,
    auth: AuthContext,
    Json(request_body): Json<ClaimPrebuildRequest>,
) -> Result<Json<crate::workspaces::WorkspaceView>, ApiError> {
    auth.require_scope(SCOPE_WORKSPACE_CREATE)?;
    let db = state.db.as_ref().ok_or_else(unavailable)?;
    crate::workspaces::validate_workspace_name(&request_body.name).map_err(ApiError::from)?;
    let service = WorkspaceService::from_state(&state)?;
    let parameters: Vec<libredev_types::templates::BuildParameter> = request_body
        .parameters
        .iter()
        .map(|parameter| libredev_types::templates::BuildParameter {
            name: parameter.name.clone(),
            value: parameter.value.clone(),
        })
        .collect();
    let request = ClaimRequest {
        template_id: request_body.template_id,
        preset_id: request_body.preset_id,
        name: request_body.name.clone(),
        parameters: &parameters,
    };
    let claimed = try_claim(
        db,
        &state
            .config
            .access_url
            .as_ref()
            .map_or_else(String::new, std::string::ToString::to_string),
        auth.user.id,
        &auth.user.username,
        auth.user.role == Role::Owner,
        &request,
    )
    .await
    .map_err(ApiError::from)?;
    if let Claimed::Yes(outcome) = claimed {
        // No WorkspaceCreated notification on the claim path: the pool
        // already created the workspace row, and re-notifying the human
        // half of the transfer is noise the reference also avoids.
        tracing::info!(
            workspace_id = %outcome.workspace_id,
            user_id = %auth.user.id,
            "prebuild claimed"
        );
        let view = service
            .view(outcome.workspace_id)
            .await
            .map_err(ApiError::from)?;
        return Ok(Json(view));
    }
    // Cold fallback: identical create semantics as POST /workspaces.
    let create = libredev_types::workspaces::CreateWorkspaceRequest {
        name: request_body.name,
        template_id: request_body.template_id,
        template_version_id: None,
        preset_id: request_body.preset_id,
        parameters,
        autostart_schedule: None,
        ttl_ms: None,
    };
    let view = service
        .create(&auth, create)
        .await
        .map_err(ApiError::from)?;
    Ok(Json(view))
}
