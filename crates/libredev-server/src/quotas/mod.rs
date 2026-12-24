//! Quota API (quota schema v2: generic whole credits/day).
//!
//! New `*_credits` fields are authoritative for quota behavior. Deprecated
//! `*_ms` fields remain readable/writable as quota-v1 uptime-millisecond
//! compatibility data and are never converted to credits. Group credit
//! allowances sum; an explicit per-user `allowance_credits` overrides that sum.
//! Consumption is derived from the latest build contribution of each live,
//! non-prebuild workspace, never from historical uptime or build sums.

pub mod enforce;

use axum::Json;
use axum::Router;
use axum::extract::{Path, Query, State};
use axum::http::request::Parts;
use axum::routing::get;
use chrono::Utc;
use serde::Deserialize;
use serde_json::json;
use sqlx::PgPool;
use uuid::Uuid;

use libredev_types::quotas::{QuotaPolicy, UpdateQuotaPolicy, WorkspaceQuota};

use crate::ApiError;
use crate::AppState;
use crate::audit::{AuditAction, AuditEvent, AuditResource, AuditResourceType};
use crate::authn::AuthContext;
use crate::authorization::{Action, Authorizer, Resource, resources};

/// The quota routes (paths relative to `/api/v1`). Merged by
/// `router.rs::api_router_with_auth`.
pub fn routes() -> Router<AppState> {
    Router::new()
        .route(
            "/organizations/{organization}/quotas",
            get(list_organization_policies).put(put_organization_policy),
        )
        .route("/users/{user}/quota", get(get_user_quota))
        .route(
            "/users/{user}/workspace-quota",
            get(get_user_workspace_quota),
        )
}

fn internal(context: &str, error: &sqlx::Error) -> ApiError {
    tracing::warn!(%error, context, "quota query failed");
    ApiError::from(
        libredev_common::Error::internal("The request could not be completed.")
            .with_detail(format!("{context}: {error}")),
    )
}

fn validation(field: &str, detail: impl Into<String>) -> ApiError {
    ApiError::from(
        libredev_common::Error::validation("Invalid request body.").with_validation(field, detail),
    )
}

fn not_found() -> ApiError {
    ApiError::from(libredev_common::Error::not_found())
}

/// `?organization_id=` is required on the per-user reads (coder parity:
/// quota budgets are per organization).
#[derive(Debug, Deserialize)]
struct OrganizationQuery {
    #[serde(default)]
    organization_id: Option<Uuid>,
}

fn require_organization(query: &OrganizationQuery) -> Result<Uuid, ApiError> {
    query.organization_id.ok_or_else(|| {
        validation(
            "organization_id",
            "the organization the quota state belongs to is required",
        )
    })
}

/// Resolve `{user}` as a user id or username, matching the users tree.
async fn resolve_user(db: &PgPool, raw: &str) -> Result<Uuid, ApiError> {
    let id: Option<Uuid> = Uuid::parse_str(raw).ok();
    let resolved: Option<Uuid> = sqlx::query_scalar(
        "SELECT id FROM users
         WHERE deleted_at IS NULL AND (id = $1 OR username = $2)",
    )
    .bind(id)
    .bind(raw)
    .fetch_optional(db)
    .await
    .map_err(|error| internal("resolve user", &error))?;
    resolved.ok_or_else(not_found)
}

async fn is_member(db: &PgPool, user_id: Uuid, organization_id: Uuid) -> Result<bool, ApiError> {
    let member: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM organization_members
         WHERE user_id = $1 AND organization_id = $2)",
    )
    .bind(user_id)
    .bind(organization_id)
    .fetch_one(db)
    .await
    .map_err(|error| internal("org membership", &error))?;
    Ok(member)
}

/// The organization-read funnel for foreign-target quota reads. Always
/// engine-evaluated, including for deployment owners: the owner's site-wide
/// grants intersect the credential's token scope and resource allow-list
/// inside [`Authorizer::decision`], so empty- or read-only-scope owner PATs
/// and PATs allow-listed to another organization deny exactly like any
/// other principal, while sessions and unpinned `libredev:all` owner
/// credentials keep the full-scope posture. Never call this on the
/// self-quota membership path (see [`require_quota_read`]): members reach
/// their OWN quota through membership plus the handlers' coarse `read`
/// token-scope gate, not through an organization grant.
fn require_org_read(authz: &Authorizer, organization_id: Uuid) -> Result<(), ApiError> {
    authz.require(
        Action::Read,
        &Resource::new(resources::ORGANIZATION)
            .with_id(organization_id)
            .in_org(organization_id),
    )
}

async fn organization_exists(db: &PgPool, organization_id: Uuid) -> Result<bool, ApiError> {
    let exists: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM organizations WHERE id = $1 AND deleted_at IS NULL)",
    )
    .bind(organization_id)
    .fetch_one(db)
    .await
    .map_err(|error| internal("org existence", &error))?;
    Ok(exists)
}

/// Return `(credit allowance, legacy millisecond allowance)` summed over the
/// owner's live groups. The two unit families are independent.
async fn group_allowances(
    db: &PgPool,
    owner_id: Uuid,
    organization_id: Uuid,
) -> Result<(i64, i64), ApiError> {
    let row = sqlx::query_as::<_, (Option<i64>, Option<i64>)>(
        "SELECT COALESCE(SUM(COALESCE(g.quota_allowance_credits, 0))::bigint, 0),
                COALESCE(SUM(g.quota_allowance_ms)::bigint, 0)
         FROM group_members gm
         JOIN groups g ON g.id = gm.group_id
         WHERE gm.user_id = $1 AND g.organization_id = $2 AND g.deleted_at IS NULL",
    )
    .bind(owner_id)
    .bind(organization_id)
    .fetch_one(db)
    .await
    .map_err(|error| internal("group quota defaults", &error))?;
    Ok((row.0.unwrap_or_default(), row.1.unwrap_or_default()))
}

/// Latest-build-only generic credit consumption.
async fn consumed_credits(
    db: &PgPool,
    owner_id: Uuid,
    organization_id: Uuid,
) -> Result<i64, ApiError> {
    let consumed: Option<i64> = sqlx::query_scalar(
        "SELECT COALESCE(SUM(COALESCE(lb.quota_consumed_credits, 0))::bigint, 0)
         FROM workspaces w
         LEFT JOIN LATERAL (
             SELECT b.quota_consumed_credits
             FROM workspace_builds b
             WHERE b.workspace_id = w.id
             ORDER BY b.build_number DESC
             LIMIT 1
         ) lb ON TRUE
         WHERE w.owner_id = $1 AND w.organization_id = $2
           AND w.deleted_at IS NULL AND w.is_prebuild = false",
    )
    .bind(owner_id)
    .bind(organization_id)
    .fetch_one(db)
    .await
    .map_err(|error| internal("latest-build credit consumption", &error))?;
    Ok(consumed.unwrap_or_default())
}

#[allow(clippy::too_many_arguments)]
fn policy_view(
    owner_id: Uuid,
    organization_id: Uuid,
    credit_override: Option<i64>,
    group_credits: i64,
    consumed_credits: i64,
    allowance_ms: i64,
    consumed_ms: i64,
    fence_version: i64,
    updated_at: chrono::DateTime<Utc>,
) -> QuotaPolicy {
    QuotaPolicy {
        owner_id,
        organization_id,
        allowance_credits: credit_override.unwrap_or(group_credits),
        consumed_credits,
        allowance_ms,
        consumed_ms,
        fence_version,
        updated_at,
    }
}

/// The stored policy or the synthetic effective group default. Credit
/// consumption is always derived, including when a legacy row already exists.
async fn effective_policy(
    db: &PgPool,
    owner_id: Uuid,
    organization_id: Uuid,
) -> Result<QuotaPolicy, ApiError> {
    let row = sqlx::query_as::<_, (Option<i64>, i64, i64, i64, chrono::DateTime<Utc>)>(
        "SELECT allowance_credits, allowance_ms, consumed_ms, fence_version, updated_at
         FROM quota_policies WHERE owner_id = $1 AND organization_id = $2",
    )
    .bind(owner_id)
    .bind(organization_id)
    .fetch_optional(db)
    .await
    .map_err(|error| internal("fetch quota policy", &error))?;
    let (group_credits, group_ms) = group_allowances(db, owner_id, organization_id).await?;
    let consumed_credits = consumed_credits(db, owner_id, organization_id).await?;
    if let Some((credit_override, allowance_ms, consumed_ms, fence_version, updated_at)) = row {
        return Ok(policy_view(
            owner_id,
            organization_id,
            credit_override,
            group_credits,
            consumed_credits,
            allowance_ms,
            consumed_ms,
            fence_version,
            updated_at,
        ));
    }
    Ok(policy_view(
        owner_id,
        organization_id,
        None,
        group_credits,
        consumed_credits,
        group_ms,
        0,
        0,
        Utc::now(),
    ))
}

/// `GET /organizations/{organization}/quotas`: stored policy rows with their
/// effective credit allowance and latest-build consumption.
async fn list_organization_policies(
    State(state): State<AppState>,
    authz: Authorizer,
    auth: AuthContext,
    Path(organization_id): Path<Uuid>,
) -> Result<Json<Vec<QuotaPolicy>>, ApiError> {
    let db = crate::users::pool(&state)?;
    if !organization_exists(db, organization_id).await? {
        return Err(not_found());
    }
    // Coarse scope gate: listing an organization's quota policies is a
    // `read`-scoped operation, and the `organization:manage` authority that
    // owns the PUT gate below may read the budgets it administers. Sessions
    // and `libredev:all` credentials pass either arm; an empty-scope PAT or
    // one whose scopes are neither `read` nor `organization:manage` is
    // refused before the engine, and either way the engine still decides
    // the organization grant (so a manage-PAT without the role never lists).
    auth.require_scope("read")
        .or_else(|_| auth.require_scope("organization:manage"))
        .map_err(|error| error.error)?;
    require_org_read(&authz, organization_id)?;
    let rows = sqlx::query_as::<_, (Uuid, Option<i64>, i64, i64, i64, chrono::DateTime<Utc>)>(
        "SELECT owner_id, allowance_credits, allowance_ms, consumed_ms, fence_version, updated_at
         FROM quota_policies WHERE organization_id = $1
         ORDER BY owner_id",
    )
    .bind(organization_id)
    .fetch_all(db)
    .await
    .map_err(|error| internal("list quota policies", &error))?;
    let mut policies = Vec::with_capacity(rows.len());
    for (owner_id, credit_override, allowance_ms, consumed_ms, fence_version, updated_at) in rows {
        let (group_credits, _) = group_allowances(db, owner_id, organization_id).await?;
        let consumed_credits = consumed_credits(db, owner_id, organization_id).await?;
        policies.push(policy_view(
            owner_id,
            organization_id,
            credit_override,
            group_credits,
            consumed_credits,
            allowance_ms,
            consumed_ms,
            fence_version,
            updated_at,
        ));
    }
    Ok(Json(policies))
}

/// `PUT /organizations/{organization}/quotas`: upsert exactly one unit
/// family's explicit per-user allowance. Credit writes override group-summed
/// credits; legacy writes affect only deprecated millisecond columns.
async fn put_organization_policy(
    State(state): State<AppState>,
    authz: Authorizer,
    auth: AuthContext,
    parts: Parts,
    Path(organization_id): Path<Uuid>,
    Json(body): Json<UpdateQuotaPolicy>,
) -> Result<Json<QuotaPolicy>, ApiError> {
    let db = crate::users::pool(&state)?;
    if !organization_exists(db, organization_id).await? {
        return Err(not_found());
    }
    // Coarse scope gate (organization-management parity): quota budgets are
    // organization administration, so mutation is a named `organization:manage`
    // authority. Sessions and `libredev:all` owner credentials pass;
    // read-only or narrowly scoped owner PATs are refused up front.
    auth.require_scope("organization:manage")
        .map_err(|error| error.error)?;
    // Engine-evaluated even for deployment owners: the owner's site-wide
    // grants intersect the credential's token scope and resource allow-list
    // (a PAT allow-listed to another organization denies; an unpinned
    // full-scope credential keeps the intended owner posture).
    authz.require(
        Action::Update,
        &Resource::new(resources::ORGANIZATION)
            .with_id(organization_id)
            .in_org(organization_id),
    )?;
    match (body.allowance_credits, body.allowance_ms) {
        (Some(_), Some(_)) => {
            return Err(validation(
                "allowance_credits",
                "supply exactly one of allowance_credits or deprecated allowance_ms",
            ));
        }
        (None, None) => {
            return Err(validation(
                "allowance_credits",
                "supply exactly one of allowance_credits or deprecated allowance_ms",
            ));
        }
        (Some(allowance), _) if allowance < 0 => {
            return Err(validation(
                "allowance_credits",
                "the credit allowance cannot be negative",
            ));
        }
        (_, Some(allowance)) if allowance < 0 => {
            return Err(validation(
                "allowance_ms",
                "the legacy millisecond allowance cannot be negative",
            ));
        }
        _ => {}
    }
    if !is_member(db, body.owner_id, organization_id).await? {
        return Err(not_found());
    }
    sqlx::query(
        "INSERT INTO quota_policies
             (owner_id, organization_id, allowance_credits, allowance_ms, consumed_ms, fence_version)
         VALUES ($1, $2, $3, COALESCE($4, 0), 0, 1)
         ON CONFLICT (owner_id, organization_id) DO UPDATE
             SET allowance_credits = CASE WHEN $3::bigint IS NOT NULL
                                          THEN $3 ELSE quota_policies.allowance_credits END,
                 allowance_ms = CASE WHEN $4::bigint IS NOT NULL
                                     THEN $4 ELSE quota_policies.allowance_ms END,
                 fence_version = quota_policies.fence_version + 1,
                 updated_at = now()",
    )
    .bind(body.owner_id)
    .bind(organization_id)
    .bind(body.allowance_credits)
    .bind(body.allowance_ms)
    .execute(db)
    .await
    .map_err(|error| internal("upsert quota policy", &error))?;
    let policy = effective_policy(db, body.owner_id, organization_id).await?;
    let mut event = AuditEvent::from_auth(
        &parts,
        &auth,
        AuditAction::Write,
        AuditResource::new(AuditResourceType::User, body.owner_id.to_string()),
    )
    .with_additional(json!({
        "kind": "quota_allowance_updated",
        "organization_id": organization_id.to_string(),
        "allowance_credits": body.allowance_credits,
        "allowance_ms": body.allowance_ms,
        "fence_version": policy.fence_version,
    }));
    event.organization_id = Some(organization_id);
    crate::users::record_audit(&state.audit, &event).await?;
    Ok(Json(policy))
}

/// Shared guard for the per-user quota reads. The self-target path is the
/// intentional self-service posture: membership plus the handlers' coarse
/// `read` token-scope gate, never a second organization authorization (an
/// ordinary member has no organization grant). Cross-user targets always go
/// through [`require_org_read`], so the engine enforces the credential's
/// token scope and resource allow-list at the organization address: an
/// allow-list pinned to this organization reads, one pinned elsewhere (or
/// to concrete rows only) denies, and the owner bit grants nothing on its
/// own.
async fn require_quota_read(
    db: &PgPool,
    authz: &Authorizer,
    auth: &AuthContext,
    target: Uuid,
    organization_id: Uuid,
) -> Result<(), ApiError> {
    if target == auth.user.id {
        if is_member(db, target, organization_id).await? {
            return Ok(());
        }
        return Err(not_found());
    }
    if !organization_exists(db, organization_id).await? {
        return Err(not_found());
    }
    require_org_read(authz, organization_id)
}

/// `GET /users/{user}/quota?organization_id=`: effective credit budget and
/// latest-build consumption, plus deprecated legacy fields.
async fn get_user_quota(
    State(state): State<AppState>,
    authz: Authorizer,
    auth: AuthContext,
    Path(raw): Path<String>,
    Query(query): Query<OrganizationQuery>,
) -> Result<Json<QuotaPolicy>, ApiError> {
    let db = crate::users::pool(&state)?;
    auth.require_scope("read").map_err(|error| error.error)?;
    let organization_id = require_organization(&query)?;
    let target = resolve_user(db, &raw).await?;
    require_quota_read(db, &authz, &auth, target, organization_id).await?;
    Ok(Json(effective_policy(db, target, organization_id).await?))
}

/// `GET /users/{user}/workspace-quota?organization_id=`: each live,
/// non-prebuild workspace's latest-build credit contribution. `cost_known`
/// distinguishes an unknown start cost from a verified zero/non-start cost.
async fn get_user_workspace_quota(
    State(state): State<AppState>,
    authz: Authorizer,
    auth: AuthContext,
    Path(raw): Path<String>,
    Query(query): Query<OrganizationQuery>,
) -> Result<Json<Vec<WorkspaceQuota>>, ApiError> {
    let db = crate::users::pool(&state)?;
    auth.require_scope("read").map_err(|error| error.error)?;
    let organization_id = require_organization(&query)?;
    let target = resolve_user(db, &raw).await?;
    require_quota_read(db, &authz, &auth, target, organization_id).await?;
    let policy = effective_policy(db, target, organization_id).await?;
    let rows = sqlx::query_as::<_, (Uuid, i64, Option<i64>, Option<String>, Option<i64>)>(
        "SELECT w.id,
                COALESCE(lb.quota_consumed_credits, 0)::bigint AS consumed_credits,
                lb.daily_cost_credits,
                lb.transition::text,
                lb.daily_cost_ms::bigint AS consumed_ms
         FROM workspaces w
         LEFT JOIN LATERAL (
             SELECT daily_cost_credits, quota_consumed_credits, daily_cost_ms, transition
             FROM workspace_builds
             WHERE workspace_id = w.id
             ORDER BY build_number DESC LIMIT 1
         ) lb ON TRUE
         WHERE w.owner_id = $1 AND w.organization_id = $2
           AND w.deleted_at IS NULL AND w.is_prebuild = false
         ORDER BY lower(w.name)",
    )
    .bind(target)
    .bind(organization_id)
    .fetch_all(db)
    .await
    .map_err(|error| internal("list workspace quota", &error))?;
    Ok(Json(
        rows.into_iter()
            .map(
                |(workspace_id, consumed_credits, daily_cost, transition, consumed_ms)| {
                    WorkspaceQuota {
                        workspace_id,
                        allowance_credits: policy.allowance_credits,
                        consumed_credits,
                        cost_known: transition.as_deref() != Some("start") || daily_cost.is_some(),
                        allowance_ms: policy.allowance_ms,
                        consumed_ms,
                    }
                },
            )
            .collect(),
    ))
}
