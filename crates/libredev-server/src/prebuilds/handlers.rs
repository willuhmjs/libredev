//! HTTP surface: admin pool CRUD under the template tree, the preset
//! enumeration routes (the active version's
//! `GET /templates/{template_id}/presets` plus the version-scoped
//! `GET /templates/{template_id}/versions/{version_id}/presets`), the
//! `POST /workspaces/claim-prebuild` endpoint, and the operational
//! controls (deployment-wide reconciliation pause, per-preset invalidation,
//! and the atomic bulk invalidation of every preset on the template's
//! active version).
//!
//! Authorization mirrors the templates lane exactly: every pool/preset route
//! funnels through the shared scoped template authorizer (resolved role
//! grants intersected with the credential's scope, the creator-owner floor,
//! and template ACLs — see `templates::lifecycle::authorize_template`), with
//! action-appropriate verbs (reads evaluate `Read`, pool writes `Update`,
//! deletes `Delete`). Existence-hiding is preserved: a template the caller
//! cannot even read answers `404`, a readable-but-insufficient template
//! answers `403`. Token scopes keep the coarse outer gate (`template:manage`
//! for writes, matching the templates lane; reads need no scope, like
//! sibling template GETs). The reconciliation pause gates on the deployment
//! pseudo-resource instead (rotation/scheduling precedent, fail-closed for
//! resource-restricted PATs). Claims carry the create/claim preflight
//! (`claim::check_claim_preflight`): visibility plus deprecation refusal
//! before any member is consumed, with the decisive checks re-run inside the
//! claim transaction.
//!
//! Org isolation stays structural: pools resolve through their template's
//! organization and claims only consider pools in organizations the caller
//! belongs to (or the site owner bypass).

use axum::Json;
use axum::Router;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::routing::{delete, get, post};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use libredev_types::templates::{
    BuildParameter, PrebuildPool, PrebuildPoolStatus, TemplatePreset, UpsertPrebuildPool,
};
use libredev_types::workspaces::ClaimPrebuildRequest;

use crate::audit::AuditOutbox;
use crate::authn::AuthContext;
use crate::authn::store::Role;
use crate::authorization::engine::evaluate;
use crate::authorization::guard::Authorizer;
use crate::authorization::resolve::Authz;
use crate::authorization::{Acl, Action, Grant, Level, Resource, resources};
use crate::workspaces::WorkspaceService;
use crate::{ApiError, AppState};

use super::claim::{ClaimRequest, Claimed, check_claim_preflight, try_claim};
use super::cron::{CronSpec, ScheduleWindow, parse_timezone, schedule_window};
use super::store;
use super::{HARD_FAILURE_LIMIT, member_state, pool_status};

/// Token scope every pool write requires, matching the templates lane.
/// RBAC (the authorizer below) still decides the action; this is the coarse
/// credential gate in front of it.
const SCOPE_TEMPLATE_MANAGE: &str = "template:manage";
/// Token scope the claim endpoint requires, matching the workspace create
/// path (a claim *is* a create that finds a warm member).
const SCOPE_WORKSPACE_CREATE: &str = "workspace:create";
/// Site pseudo-resource guarding the deployment-wide reconciliation pause
/// (same resource name the scheduling and rotation surfaces gate on).
const DEPLOYMENT_RESOURCE: &str = "deployment";

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/workspaces/claim-prebuild", post(claim_prebuild))
        .route("/templates/{template_id}/presets", get(list_presets))
        .route(
            "/templates/{template_id}/versions/{version_id}/presets",
            get(list_version_presets),
        )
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
        .route(
            "/templates/{template_id}/presets/{preset_id}/invalidate",
            post(invalidate_preset),
        )
        .route(
            "/templates/{template_id}/prebuilds/invalidate",
            post(bulk_invalidate_active_version_presets),
        )
        .route(
            "/prebuilds/reconciliation",
            get(read_reconciliation).put(update_reconciliation),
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

fn forbidden() -> ApiError {
    ApiError::from(libredev_common::Error::forbidden(
        "You do not have permission to perform this action.",
    ))
}

fn parse_path_id(raw: &str) -> Result<Uuid, ApiError> {
    Uuid::parse_str(raw).map_err(|_| not_found())
}

/// Load the pool route's template row. Existence facts only (404 on missing
/// or soft-deleted); every authorization decision belongs to
/// [`authorize_template_action`], so route handlers resolve the resource
/// before any RBAC-dependent read.
async fn load_pool_template(
    state: &AppState,
    template_id: Uuid,
) -> Result<store::TemplateTarget, ApiError> {
    let db = state.db.as_ref().ok_or_else(unavailable)?;
    store::load_template(db, template_id)
        .await
        .map_err(ApiError::from)?
        .ok_or_else(not_found)
}

/// The shared scoped template authorizer, applied to pool/preset routes.
/// Mirrors `templates::lifecycle::authorize_template` step for step: resolve
/// the actor's role grants, intersect with the credential's derived scope
/// (`resolved.actor.scope`), push the creator-owner floor, then evaluate the
/// requested action against the fully attributed template resource
/// (id/owner/org/ACL). Existence-hiding: a denied action on a template the
/// caller can read answers `403`; a template the caller cannot even read
/// answers `404`, never disclosing that it exists.
async fn authorize_template_action(
    state: &AppState,
    auth: &AuthContext,
    template: &store::TemplateTarget,
    action: Action,
) -> Result<(), ApiError> {
    let db = state.db.as_ref().ok_or_else(unavailable)?;
    let mut resolved = Authz::new(db.clone())
        .resolve_user(auth.user.id, auth.user.role == Role::Owner)
        .await
        .map_err(crate::authorization::resolve::ResolveError::into_api_error)?;
    resolved.actor.scope = auth.authorization_scope();
    resolved
        .grants
        .push(Grant::allow(Level::User, resources::TEMPLATE, "*", None));
    let resource = Resource::new(resources::TEMPLATE)
        .with_id(template.id)
        .with_owner(template.created_by)
        .in_org(template.organization_id)
        .with_acl(Acl::from_columns(&template.user_acl, &template.group_acl));
    if evaluate(&resolved.actor, &resolved.grants, action, &resource).is_allow() {
        return Ok(());
    }
    if action != Action::Read
        && evaluate(&resolved.actor, &resolved.grants, Action::Read, &resource).is_allow()
    {
        return Err(forbidden());
    }
    Err(not_found())
}

/// Gate the deployment-wide reconciliation pause on the deployment
/// pseudo-resource. Mirrors `workspaces::scheduling::require_deployment_action`:
/// deployment settings are an ID-less site resource, so a PAT resource
/// allow-list cannot prove the global resource is included — fail closed
/// rather than treating the type-set check as unrestricted.
async fn require_deployment_action(
    state: &AppState,
    auth: &AuthContext,
    action: Action,
) -> Result<(), ApiError> {
    if auth
        .authorization_scope()
        .is_some_and(|scope| !scope.any_resource)
    {
        return Err(forbidden());
    }
    let authorizer = Authorizer::from_context(state, auth).await?;
    authorizer.require(action, &Resource::new(DEPLOYMENT_RESOURCE))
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
    let template = load_pool_template(&state, template_id).await?;
    authorize_template_action(&state, &auth, &template, Action::Read).await?;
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
    let template = load_pool_template(&state, template_id).await?;
    authorize_template_action(&state, &auth, &template, Action::Read).await?;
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
        let window = schedule_window(&record.schedule_cron, &record.schedule_timezone, now);
        // Invalid cron keeps the existing graceful open-window behavior. An
        // invalid stored zone is different: it is visibly validation-failed
        // and closed, never an implicit UTC schedule.
        let in_window = matches!(window, ScheduleWindow::Open | ScheduleWindow::InvalidCron);
        let status = pool_status_for_window(&record.status, window);
        views.push(PrebuildPoolStatus {
            pool_id: record.id,
            preset_id: record.preset_id,
            preset_name: record.preset_name.clone(),
            status,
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

/// The existing health vocabulary doubles as the degraded-state signal without
/// changing the status DTO. Invalid stored zones are validation-failed even
/// before the next reconciler sweep; other health values pass through unchanged.
fn pool_status_for_window(status: &str, window: ScheduleWindow) -> String {
    if window == ScheduleWindow::InvalidTimezone {
        pool_status::VALIDATION_FAILED.to_owned()
    } else {
        status.to_owned()
    }
}

/// Validate and canonicalize the zone before it reaches the pool row. The DTO
/// remains a plain string; `chrono-tz` is the authority on whether that string
/// denotes a real IANA zone rather than merely a plausible name.
fn validate_pool_timezone(timezone: &str) -> Result<String, String> {
    parse_timezone(timezone)
        .map(|zone| zone.name().to_owned())
        .map_err(|error| error.0)
}

async fn put_pool(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(template_id): Path<String>,
    Json(request): Json<UpsertPrebuildPool>,
) -> Result<(StatusCode, Json<PrebuildPool>), ApiError> {
    let template_id = parse_path_id(&template_id)?;
    auth.require_scope(SCOPE_TEMPLATE_MANAGE)?;
    let template = load_pool_template(&state, template_id).await?;
    authorize_template_action(&state, &auth, &template, Action::Update).await?;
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
    let timezone = validate_pool_timezone(&timezone).map_err(|error| {
        ApiError::from(
            libredev_common::Error::validation(format!(
                "schedule_timezone must be a valid IANA timezone name: {error}"
            ))
            .with_validation("schedule_timezone", "invalid timezone"),
        )
    })?;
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
    // Required Git provider links cannot be satisfied by a warm machine: the
    // reconciler builds members as the prebuilds system user before any
    // claimer exists, so there is no owner to authenticate as. Refuse the
    // pool write up front; `external_auth::requirements_for_build` repeats
    // the check at enqueue depth so a version published later also fails
    // closed instead of leaking warm-creator credentials.
    let required_providers = {
        let mut conn = db
            .acquire()
            .await
            .map_err(|error| ApiError::from(store::db_err("prebuild external auth gate", error)))?;
        crate::external_auth::required_provider_ids(&mut conn, active_version)
            .await
            .map_err(ApiError::from)?
    };
    if !required_providers.is_empty() {
        return Err(ApiError::from(
            libredev_common::Error::conflict(format!(
                "Prebuild pools cannot serve this template version: it requires Git provider \
                 connection(s) ({}). Warm machines are built before any user exists, so there \
                 is no owner to authenticate as. Remove the required providers from the \
                 version or keep prebuilds off for this template.",
                required_providers.join(", ")
            ))
            .with_validation(
                "template_id",
                "active version requires Git provider connections",
            ),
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
    auth.require_scope(SCOPE_TEMPLATE_MANAGE)?;
    let template = load_pool_template(&state, template_id).await?;
    authorize_template_action(&state, &auth, &template, Action::Delete).await?;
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
        store::delete_member_workspace_tx(
            &mut tx,
            &target,
            member.workspace_id,
            &access_url,
            state.secrets.as_ref().map(|secrets| secrets.keyring()),
        )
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
// Preset enumeration and invalidation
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
/// template's active version (the version the create form offers when it
/// does not pin one). Retained unchanged for compatibility: the delivered
/// SDK, CLI, and pre-dated callers all resolve presets through this route,
/// and it stays exactly as the active version reads. A template without an
/// active version, or whose active version carries no presets, answers with
/// the empty array: unlike a pool write there is nothing to conflict about
/// on a read.
async fn list_presets(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(template_id): Path<String>,
) -> Result<Json<Vec<TemplatePreset>>, ApiError> {
    let template_id = parse_path_id(&template_id)?;
    let template = load_pool_template(&state, template_id).await?;
    authorize_template_action(&state, &auth, &template, Action::Read).await?;
    let db = state.db.as_ref().ok_or_else(unavailable)?;
    let Some(active_version) = template.active_version_id else {
        return Ok(Json(Vec::new()));
    };
    let records = store::list_presets_for_version(db, active_version)
        .await
        .map_err(ApiError::from)?;
    Ok(Json(records.iter().map(preset_dto).collect()))
}

/// `GET /templates/{template_id}/versions/{version_id}/presets`: the
/// parameter presets of one specific version — the enumeration behind
/// pinning an older succeeded version in a creation form (a preset id must
/// name a preset of the *built* version, so the picker needs the pinned
/// version's own list). The template-read RBAC and PAT ceilings are exactly
/// the active-version route's (same authorizer, no token scope for reads).
/// The version must belong to the template: a foreign template/version pair
/// answers `404`, byte-identical to the unknown-id answer, so the route
/// never discloses cross-template structure. Any version without presets —
/// or with an import that has not settled — answers the empty array: this is
/// a read, not a create preflight, and the build-time gates stay where they
/// are.
async fn list_version_presets(
    State(state): State<AppState>,
    auth: AuthContext,
    Path((template_id, version_id)): Path<(String, String)>,
) -> Result<Json<Vec<TemplatePreset>>, ApiError> {
    let template_id = parse_path_id(&template_id)?;
    let version_id = parse_path_id(&version_id)?;
    let template = load_pool_template(&state, template_id).await?;
    authorize_template_action(&state, &auth, &template, Action::Read).await?;
    let db = state.db.as_ref().ok_or_else(unavailable)?;
    if !store::version_belongs_to_template(db, version_id, template.id)
        .await
        .map_err(ApiError::from)?
    {
        return Err(not_found());
    }
    let records = store::list_presets_for_version(db, version_id)
        .await
        .map_err(ApiError::from)?;
    Ok(Json(records.iter().map(preset_dto).collect()))
}

/// Wire view of the per-preset invalidation stamp.
#[derive(Serialize)]
struct PresetInvalidationView {
    preset_id: Uuid,
    invalidated_at: DateTime<Utc>,
}

/// `POST /templates/{template_id}/presets/{preset_id}/invalidate`: stamp the
/// preset's durable invalidation instant. Template `Update` RBAC (the same
/// authorizer gate as pool writes). The next reconciliation sweep drains
/// every pool member of the preset created before the stamp and refills the
/// deficit; claimed workspaces belong to their users and are never touched.
/// The stamp and its audit row commit in one transaction. Idempotent: each
/// call re-stamps to `now()` and the sweep is level-triggered.
async fn invalidate_preset(
    State(state): State<AppState>,
    auth: AuthContext,
    Path((template_id, preset_id)): Path<(String, String)>,
) -> Result<Json<PresetInvalidationView>, ApiError> {
    let template_id = parse_path_id(&template_id)?;
    let preset_id = parse_path_id(&preset_id)?;
    auth.require_scope(SCOPE_TEMPLATE_MANAGE)?;
    let template = load_pool_template(&state, template_id).await?;
    authorize_template_action(&state, &auth, &template, Action::Update).await?;
    let db = state.db.as_ref().ok_or_else(unavailable)?;

    let mut tx = db.begin().await.map_err(|error| {
        ApiError::from(store::db_err(
            "begin preset invalidation transaction",
            error,
        ))
    })?;
    let invalidated_at = store::invalidate_preset_tx(&mut tx, preset_id, template.id)
        .await
        .map_err(ApiError::from)?
        .ok_or_else(not_found)?;
    let mut event = store::preset_event(
        crate::audit::event::AuditAction::Write,
        preset_id,
        template.organization_id,
        "prebuild preset invalidated",
        serde_json::json!({
            "kind": "prebuild_preset_invalidate",
            "template_id": template.id.to_string(),
            "invalidated_at": invalidated_at.to_rfc3339(),
        }),
    );
    event.user_id = Some(auth.user.id);
    store::insert_event_tx(&mut tx, &event)
        .await
        .map_err(ApiError::from)?;
    tx.commit().await.map_err(|error| {
        ApiError::from(store::db_err(
            "commit preset invalidation transaction",
            error,
        ))
    })?;
    tracing::info!(
        %preset_id,
        %template_id,
        user_id = %auth.user.id,
        "prebuild preset invalidated"
    );
    Ok(Json(PresetInvalidationView {
        preset_id,
        invalidated_at,
    }))
}

/// Wire view of one bulk active-version invalidation. Not a `libredev-types`
/// DTO on purpose: registering the schema belongs to the OpenAPI surface
/// lane (see the lane report's handoff), and this view has exactly one
/// producer and consumer pair until then.
#[derive(Serialize)]
struct BulkPresetInvalidationView {
    active_version_id: Uuid,
    invalidated_at: DateTime<Utc>,
    preset_ids: Vec<Uuid>,
}

/// `POST /templates/{template_id}/prebuilds/invalidate`: atomically stamp
/// the durable invalidation instant of **every** preset on the template's
/// active version and return their ids. Template `Update` RBAC and the
/// `template:manage` PAT ceiling are exactly the per-preset route's (same
/// authorizer, same existence hiding); the route takes no preset id because
/// the active version is the selector.
///
/// One transaction owns the whole stamp: it locks the template row (`FOR
/// UPDATE`, the row the templates lane moves on republish), re-checks the
/// active version *under that lock*, and lets the bulk `UPDATE` re-assert
/// eligibility per row (preset of this template's active version), so a
/// concurrent republish can never let a preset of a stale version slip in.
/// Each stamp gets its audit row and, when the recorder exports, its
/// transactional outbox entry — all stamps, audit rows, and outbox rows
/// commit together or none do; any failure rolls the transaction back.
///
/// Draining stays where it already is: the level-triggered reconciler sweep
/// drains every pool member created before the stamp and refills the
/// deficit, exactly as for a per-preset stamp, so callers never need a
/// client-side loop. Re-running is idempotent (re-stamps to now; an already
/// drained fleet drains nothing). An empty preset set — or a template whose
/// active version carries no presets — is the `200` empty answer: like the
/// enumeration reads there is nothing to conflict about. A template without
/// an active version is the same `409` the pool writes answer: bulk
/// invalidation targets the version the reconciler builds, and there is
/// none.
async fn bulk_invalidate_active_version_presets(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(template_id): Path<String>,
) -> Result<Json<BulkPresetInvalidationView>, ApiError> {
    let template_id = parse_path_id(&template_id)?;
    auth.require_scope(SCOPE_TEMPLATE_MANAGE)?;
    let template = load_pool_template(&state, template_id).await?;
    authorize_template_action(&state, &auth, &template, Action::Update).await?;
    let db = state.db.as_ref().ok_or_else(unavailable)?;

    let mut tx = db.begin().await.map_err(|error| {
        ApiError::from(store::db_err(
            "begin bulk preset invalidation transaction",
            error,
        ))
    })?;
    // The decision inputs (active version, organization) are read under the
    // template row lock: the pre-lock load above was only for authorization,
    // and a republish that lands in between must not widen or narrow this
    // transaction's stamp set.
    let locked = store::lock_template_for_invalidation_tx(&mut tx, template.id)
        .await
        .map_err(ApiError::from)?
        .ok_or_else(not_found)?;
    let active_version = locked.active_version_id.ok_or_else(|| {
        ApiError::from(
            libredev_common::Error::conflict(
                "The template has no active version whose presets could be invalidated.",
            )
            .with_validation("template_id", "template has no active version"),
        )
    })?;
    // One durable instant for the whole sweep, echoed even when the set is
    // empty; every member the sweep creates afterward post-dates the stamp.
    let invalidated_at = Utc::now();
    let stamps = store::bulk_invalidate_active_version_presets_tx(
        &mut tx,
        locked.id,
        active_version,
        invalidated_at,
    )
    .await
    .map_err(ApiError::from)?;
    let exports = state.audit.outbox().is_some();
    for stamp in &stamps {
        let mut event = store::preset_event(
            crate::audit::event::AuditAction::Write,
            stamp.preset_id,
            locked.organization_id,
            "prebuild presets bulk-invalidated on the active version",
            serde_json::json!({
                "kind": "prebuild_preset_bulk_invalidate",
                "template_id": locked.id.to_string(),
                "active_version_id": active_version.to_string(),
                "invalidated_at": stamp.invalidated_at.to_rfc3339(),
            }),
        );
        event.user_id = Some(auth.user.id);
        store::insert_event_tx(&mut tx, &event)
            .await
            .map_err(ApiError::from)?;
        // Same discipline as the claim transaction: the export row rides
        // this transaction (never the recorder's standalone fallback), so a
        // rollback leaves neither a stamp nor an export behind.
        if exports {
            AuditOutbox::enqueue_tx(&mut tx, &event).await.map_err(|error| {
                ApiError::from(libredev_common::Error::from_source(
                    "prebuild bulk invalidation audit outbox",
                    Box::new(error),
                ))
            })?;
        }
    }
    tx.commit().await.map_err(|error| {
        ApiError::from(store::db_err(
            "commit bulk preset invalidation transaction",
            error,
        ))
    })?;
    tracing::info!(
        %template_id,
        %active_version,
        preset_count = stamps.len(),
        user_id = %auth.user.id,
        "prebuild active version presets bulk-invalidated"
    );
    Ok(Json(BulkPresetInvalidationView {
        active_version_id: active_version,
        invalidated_at,
        preset_ids: stamps.iter().map(|stamp| stamp.preset_id).collect(),
    }))
}

// ---------------------------------------------------------------------------
// Deployment reconciliation control
// ---------------------------------------------------------------------------

/// Wire view of the durable global reconciliation pause.
#[derive(Serialize)]
struct ReconciliationView {
    reconciliation_paused: bool,
}

/// Request body of the pause toggle.
#[derive(Deserialize)]
struct ReconciliationRequest {
    paused: bool,
}

/// `GET /prebuilds/reconciliation`: current pause state (deployment `Read`
/// RBAC — this is an operational-visibility read like the health surface).
async fn read_reconciliation(
    State(state): State<AppState>,
    auth: AuthContext,
) -> Result<Json<ReconciliationView>, ApiError> {
    require_deployment_action(&state, &auth, Action::Read).await?;
    let db = state.db.as_ref().ok_or_else(unavailable)?;
    let paused = store::reconciliation_paused(db)
        .await
        .map_err(ApiError::from)?;
    Ok(Json(ReconciliationView {
        reconciliation_paused: paused,
    }))
}

/// `PUT /prebuilds/reconciliation`: freeze or resume the reconciliation
/// sweep deployment-wide (deployment `Update` RBAC). Paused is durable
/// (`settings` KV): the sweep refuses its pool pass until resumed, while
/// claims and admin pool writes keep working. The flag and its audit row
/// commit in one transaction.
async fn update_reconciliation(
    State(state): State<AppState>,
    auth: AuthContext,
    Json(request): Json<ReconciliationRequest>,
) -> Result<Json<ReconciliationView>, ApiError> {
    require_deployment_action(&state, &auth, Action::Update).await?;
    let db = state.db.as_ref().ok_or_else(unavailable)?;
    let mut tx = db.begin().await.map_err(|error| {
        ApiError::from(store::db_err(
            "begin reconciliation pause transaction",
            error,
        ))
    })?;
    store::set_reconciliation_paused_tx(&mut tx, request.paused)
        .await
        .map_err(ApiError::from)?;
    let mut event = crate::audit::event::AuditEvent::background(
        crate::audit::event::AuditAction::Write,
        crate::audit::event::AuditResource::new(
            crate::audit::event::AuditResourceType::Other("prebuild_reconciliation".to_owned()),
            DEPLOYMENT_RESOURCE.to_owned(),
        ),
    );
    event.description = if request.paused {
        "prebuild reconciliation paused".to_owned()
    } else {
        "prebuild reconciliation resumed".to_owned()
    };
    event.additional_fields = serde_json::json!({
        "kind": "prebuild_reconciliation_pause",
        "paused": request.paused,
    });
    event.user_id = Some(auth.user.id);
    store::insert_event_tx(&mut tx, &event)
        .await
        .map_err(ApiError::from)?;
    tx.commit().await.map_err(|error| {
        ApiError::from(store::db_err(
            "commit reconciliation pause transaction",
            error,
        ))
    })?;
    tracing::info!(
        paused = request.paused,
        user_id = %auth.user.id,
        "prebuild reconciliation pause changed"
    );
    Ok(Json(ReconciliationView {
        reconciliation_paused: request.paused,
    }))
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
    // Full create/claim preflight before any member is consumed: the
    // template must exist, be visible to the caller (foreign templates
    // answer 404 exactly like the cold create would), and not be deprecated
    // (deprecated answers 409, identically for warm, cold, and inline
    // paths). The decisive facts are re-checked inside the claim transaction.
    check_claim_preflight(
        db,
        auth.user.id,
        auth.user.role == Role::Owner,
        request_body.template_id,
    )
    .await
    .map_err(ApiError::from)?;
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
        variable_values: request_body.variable_values.as_ref(),
        // The claim endpoint carries no secret inputs (this mirrors its
        // wire contract: no secrets field on ClaimPrebuildRequest). Pool
        // members belong to the prebuilds system user, so an empty set is
        // the only safe value across the ownership boundary.
        secrets: &[],
    };
    let claimed = try_claim(
        db,
        &state
            .config
            .access_url
            .as_ref()
            .map_or_else(String::new, std::string::ToString::to_string),
        auth.user.id,
        auth.user.id,
        &auth.user.username,
        auth.user.role == Role::Owner,
        &request,
        state.secrets.as_ref().map(|secrets| secrets.keyring()),
        Some(state.audit.clone()),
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
            .view(outcome.workspace_id, auth.user.id)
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
        variable_values: request_body.variable_values,
        autostart_schedule: None,
        ttl_ms: None,
        // No secret inputs on this endpoint's body; the cold create builds
        // the workspace with an empty secret set.
        secrets: Vec::new(),
    };
    let view = service
        .create(&auth, create)
        .await
        .map_err(ApiError::from)?;
    Ok(Json(view))
}

#[cfg(test)]
mod tests {
    use super::super::cron::ScheduleWindow;
    use super::{pool_status_for_window, validate_pool_timezone};

    #[test]
    fn pool_write_timezone_validation_rejects_non_iana_names() {
        assert_eq!(validate_pool_timezone("UTC").expect("UTC"), "UTC");
        assert_eq!(
            validate_pool_timezone("Etc/GMT+2").expect("fixed offset"),
            "Etc/GMT+2"
        );
        assert_eq!(validate_pool_timezone("").expect("default"), "UTC");
        for invalid in ["Not/AZone", "Europe Amsterdam", "+02:00", "UTC+02:00"] {
            assert!(
                validate_pool_timezone(invalid).is_err(),
                "{invalid:?} must be rejected at the pool write boundary"
            );
        }
    }

    #[test]
    fn invalid_stored_zone_is_reported_as_validation_failed() {
        assert_eq!(
            pool_status_for_window("healthy", ScheduleWindow::InvalidTimezone),
            "validation_failed"
        );
        assert_eq!(
            pool_status_for_window("healthy", ScheduleWindow::Closed),
            "healthy"
        );
        assert_eq!(
            pool_status_for_window("backoff", ScheduleWindow::InvalidCron),
            "backoff"
        );
    }
}
