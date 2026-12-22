//! Quota API (spec 02 "Quotas & usage" row; C04 uptime milliseconds).
//!
//! The exact surface: organization-scoped policy reads and allowance
//! upserts (`GET`/`PUT /organizations/{organization}/quotas`), one user's
//! quota state (`GET /users/{user}/quota?organization_id=`), and the
//! per-workspace uptime view (`GET /users/{user}/workspace-quota?
//! organization_id=`). Wire fields keep the `*_ms` names from the R3.1
//! contract (`libredev_types::quotas`); no new quota types.
//!
//! RBAC (org-scoped, spec 03): reads require `read` on the organization,
//! allowance writes require `update` on it; a user may always read their
//! own quota state inside an organization they belong to. Deployment
//! owners pass through the [`Authorizer`] funnel.
//!
//! Enforcement of these budgets lives in [`enforce`]; this module is the
//! read/edit surface only.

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
/// The id half binds as a nullable uuid so a username path parameter never
/// reaches Postgres as a malformed uuid literal.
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

fn require_org_read(authz: &Authorizer, organization_id: Uuid) -> Result<(), ApiError> {
    if authz.is_deployment_owner() {
        return Ok(());
    }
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

/// Group default budget (pool-scoped twin of the enforcement read path):
/// the summed `quota_allowance_ms` of the owner's live groups in the
/// organization.
async fn group_default(
    db: &PgPool,
    owner_id: Uuid,
    organization_id: Uuid,
) -> Result<i64, ApiError> {
    let sum: Option<i64> = sqlx::query_scalar(
        "SELECT COALESCE(SUM(g.quota_allowance_ms)::bigint, 0)
         FROM group_members gm
         JOIN groups g ON g.id = gm.group_id
         WHERE gm.user_id = $1 AND g.organization_id = $2 AND g.deleted_at IS NULL",
    )
    .bind(owner_id)
    .bind(organization_id)
    .fetch_optional(db)
    .await
    .map_err(|error| internal("group quota default", &error))?;
    Ok(sum.unwrap_or_default())
}

/// The stored policy or the synthetic effective default (no row: the group
/// default budget with zero consumption and a zero fence).
async fn effective_policy(
    db: &PgPool,
    owner_id: Uuid,
    organization_id: Uuid,
) -> Result<QuotaPolicy, ApiError> {
    let row = sqlx::query_as::<_, (i64, i64, i64, chrono::DateTime<Utc>)>(
        "SELECT allowance_ms, consumed_ms, fence_version, updated_at
         FROM quota_policies WHERE owner_id = $1 AND organization_id = $2",
    )
    .bind(owner_id)
    .bind(organization_id)
    .fetch_optional(db)
    .await
    .map_err(|error| internal("fetch quota policy", &error))?;
    if let Some((allowance_ms, consumed_ms, fence_version, updated_at)) = row {
        return Ok(QuotaPolicy {
            owner_id,
            organization_id,
            allowance_ms,
            consumed_ms,
            fence_version,
            updated_at,
        });
    }
    let allowance_ms = group_default(db, owner_id, organization_id).await?;
    Ok(QuotaPolicy {
        owner_id,
        organization_id,
        allowance_ms,
        consumed_ms: 0,
        fence_version: 0,
        updated_at: Utc::now(),
    })
}

/// `GET /organizations/{organization}/quotas`: the explicit policies stored
/// for the organization (owners without a row resolve through the user
/// quota read below).
async fn list_organization_policies(
    State(state): State<AppState>,
    authz: Authorizer,
    Path(organization_id): Path<Uuid>,
) -> Result<Json<Vec<QuotaPolicy>>, ApiError> {
    let db = crate::users::pool(&state)?;
    if !organization_exists(db, organization_id).await? {
        return Err(not_found());
    }
    require_org_read(&authz, organization_id)?;
    let rows = sqlx::query_as::<_, (Uuid, i64, i64, i64, chrono::DateTime<Utc>)>(
        "SELECT owner_id, allowance_ms, consumed_ms, fence_version, updated_at
         FROM quota_policies WHERE organization_id = $1
         ORDER BY owner_id",
    )
    .bind(organization_id)
    .fetch_all(db)
    .await
    .map_err(|error| internal("list quota policies", &error))?;
    Ok(Json(
        rows.into_iter()
            .map(
                |(owner_id, allowance_ms, consumed_ms, fence_version, updated_at)| QuotaPolicy {
                    owner_id,
                    organization_id,
                    allowance_ms,
                    consumed_ms,
                    fence_version,
                    updated_at,
                },
            )
            .collect(),
    ))
}

/// `PUT /organizations/{organization}/quotas`: upsert one owner's explicit
/// allowance (the body names `owner_id`, the R3.1 wire shape). Later
/// enforcement admits consumption against this value; stopping is never
/// blocked by an allowance lowering.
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
    if authz.is_deployment_owner() {
        // Deployment owners bypass the grant funnel, mirroring `require`.
    } else {
        authz.require(
            Action::Update,
            &Resource::new(resources::ORGANIZATION)
                .with_id(organization_id)
                .in_org(organization_id),
        )?;
    }
    if body.allowance_ms < 0 {
        return Err(validation(
            "allowance_ms",
            "the allowance cannot be negative under the millisecond contract",
        ));
    }
    if !is_member(db, body.owner_id, organization_id).await? {
        // Existence-hiding: quotas only exist for organization members.
        return Err(not_found());
    }
    let row = sqlx::query_as::<_, (i64, i64, i64, chrono::DateTime<Utc>)>(
        "INSERT INTO quota_policies
             (owner_id, organization_id, allowance_ms, consumed_ms, fence_version)
         VALUES ($1, $2, $3, 0, 1)
         ON CONFLICT (owner_id, organization_id) DO UPDATE
             SET allowance_ms = EXCLUDED.allowance_ms,
                 fence_version = quota_policies.fence_version + 1,
                 updated_at = now()
         RETURNING allowance_ms, consumed_ms, fence_version, updated_at",
    )
    .bind(body.owner_id)
    .bind(organization_id)
    .bind(body.allowance_ms)
    .fetch_one(db)
    .await
    .map_err(|error| internal("upsert quota policy", &error))?;
    let policy = QuotaPolicy {
        owner_id: body.owner_id,
        organization_id,
        allowance_ms: row.0,
        consumed_ms: row.1,
        fence_version: row.2,
        updated_at: row.3,
    };
    let mut event = AuditEvent::from_auth(
        &parts,
        &auth,
        AuditAction::Write,
        AuditResource::new(AuditResourceType::User, body.owner_id.to_string()),
    )
    .with_additional(json!({
        "kind": "quota_allowance_updated",
        "organization_id": organization_id.to_string(),
        "allowance_ms": policy.allowance_ms,
        "fence_version": policy.fence_version,
    }));
    event.organization_id = Some(organization_id);
    crate::users::record_audit(&state.audit, &event).await?;
    Ok(Json(policy))
}

/// Shared guard for the per-user quota reads: the caller may read `target`'s
/// quota in `organization_id` when they are the target (and a member of
/// that organization) or hold organization `read`.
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

/// `GET /users/{user}/quota?organization_id=`: the user's effective budget
/// and consumption in one organization.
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

/// `GET /users/{user}/workspace-quota?organization_id=`: each of the
/// user's live workspaces in the organization with its current
/// reservation ledger (`daily_cost_ms` of the latest build) against the
/// governing allowance. Settled uptime totals live on the owner policy the
/// same response family exposes.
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
    let rows = sqlx::query_as::<_, (Uuid, i64)>(
        "SELECT w.id, COALESCE(lb.daily_cost_ms, 0)::bigint AS consumed_ms
         FROM workspaces w
         LEFT JOIN LATERAL (
             SELECT daily_cost_ms FROM workspace_builds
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
            .map(|(workspace_id, consumed_ms)| WorkspaceQuota {
                workspace_id,
                allowance_ms: policy.allowance_ms,
                consumed_ms,
            })
            .collect(),
    ))
}
