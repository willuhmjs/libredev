//! `GET /provisioner-jobs`, `GET /provisioner-jobs/{job}`, and
//! `POST|PATCH /provisioner-jobs/{job}/cancel`.
//!
//! The list reads the `provisioner_jobs` queue table directly — the same
//! rows `builds::enqueue` and the template import paths insert, with the
//! `status` STORED-generated column as the single source of truth for job
//! state (spec 26 P3). Cancellation reuses `crate::builds`' cooperative
//! primitives (`cancel_job_guard` + `cancel_provisioner_job`), which publish
//! the job-canceled notification the owning daemon watches; unclaimed jobs
//! complete as canceled in the store because no daemon can observe their
//! cancellation.
//!
//! List filters: `kind`/`status` accept repeated and comma-separated values
//! from closed sets; `ids` is a repeated/comma-separated UUID list; `tags`
//! is a repeated/comma-separated `name=value` map matched with JSONB
//! containment (`@>`); `initiator` pins one initiator id; plus the
//! `organization_id` scope and the `limit`/`after` keyset cursor. Every
//! filter binds through a `$n IS NULL OR` arm of one static statement — no
//! dynamic SQL — and the cursor remains the queue sequence, so narrowing
//! filters never invalidates an open page.
//!
//! Authorization: rows are gated per row on `read provisioner_job` inside
//! the owning organization. Detail/cancel of a job the caller cannot read
//! answers 404 (existence is never confirmed across a grant boundary); a
//! job the caller can read but not cancel answers 403 on cancel. The
//! explicit `organization_id` precheck is `authz.require` with the
//! credential scope attached and no deployment-owner shortcut (the
//! neighboring daemon inventory pattern): a restricted owner PAT is refused
//! exactly like any other credential its scope does not cover.
//!
//! Template cancel policy: `workspace_build` jobs additionally honor
//! `templates.allow_user_cancel_jobs` through the shared gate in
//! `crate::builds::cancel_policy` — evaluated after the RBAC ceiling and
//! the terminal 409 guard, strictly before the cooperative cancel, with the
//! workspace/template identity resolved from the authoritative
//! `workspace_builds`/`workspaces` rows (never from the caller). Import and
//! dry-run queue kinds are a different policy family and pass through
//! unchanged; pending jobs keep the explicit non-destructive exception.
//!
//! Parent-workspace ceiling: canceling a `workspace_build` job through this
//! generic route also requires `update` on the build's parent workspace —
//! the `workspace:update` credential literal (or `libredev:all`) plus the
//! RBAC workspace update decision through the shared workspace funnel
//! (roles ∩ credential scope ∩ `resource:` allow-list ∩ owner floor),
//! evaluated against the parent row resolved from the path-pinned job id.
//! Coder's dbauthz `CancelProvisionerJob` requires the same
//! `update workspace` on the parent inside the call; both ceilings must pass
//! before the template policy and the mutation, on pending jobs included.

use std::collections::{BTreeMap, HashMap};

use axum::Json;
use axum::extract::{Path, RawQuery, State};
use chrono::{DateTime, Utc};
use libredev_types::jobs::{Job, JobInput, JobKind};
use serde_json::{Value, json};
use sqlx::{PgPool, Row as _, postgres::PgRow};
use uuid::Uuid;

use crate::audit::{AuditAction, AuditEvent, AuditResource, AuditResourceType};
use crate::authn::AuthContext;
use crate::authorization::{Action, Acl, Authorizer, Resource, evaluate, resources};
use crate::backfill::Page;
use crate::builds::{cancel_job_guard, cancel_policy, cancel_provisioner_job};
use crate::workspaces;
use crate::{ApiError, AppState};

use super::daemons::{job_status_from_text, tags_from_value};
use super::{internal, not_found, pool, validation};

/// Largest accepted `limit` per page.
const MAX_LIMIT: i64 = 100;
const DEFAULT_LIMIT: i64 = 25;

/// Cap on repeated/comma-separated `ids` and `tags` entries per request;
/// bounds the `ANY($n)` array and the containment document a client can
/// push into one query.
const MAX_FILTER_VALUES: usize = 100;

/// The `provisioner_job_type` labels accepted as `?kind=` filters.
const KIND_FILTERS: [&str; 3] = [
    "template_version_import",
    "workspace_build",
    "template_version_dry_run",
];

/// The `provisioner_job_status` labels accepted as `?status=` filters.
/// `unknown` is a wire-side serde fallback the database never emits, so it
/// is not filterable.
const STATUS_FILTERS: [&str; 6] = [
    "pending",
    "running",
    "succeeded",
    "canceling",
    "canceled",
    "failed",
];

/// Parsed and validated `GET /provisioner-jobs` query. Multi-value entries
/// are deduplicated and order-preserving; an empty parameter (`?status=`)
/// reads as absent. Query strings parse manually (rather than through the
/// `Query` extractor) because `kind`, `status`, `ids`, and `tags` accept
/// both repeated keys and comma-separated values, which urlencoded serde
/// cannot express.
#[derive(Debug, Default)]
pub struct ListQuery {
    /// Exact job kind labels: `template_version_import`, `workspace_build`,
    /// or `template_version_dry_run`; any-of when several are given.
    pub kind: Vec<String>,
    /// Exact statuses: `pending`, `running`, `succeeded`, `canceling`,
    /// `canceled`, or `failed`; any-of when several are given.
    pub status: Vec<String>,
    /// Exact job ids (`?ids=<uuid>&ids=…` or `?ids=<uuid>,…`).
    pub ids: Vec<Uuid>,
    /// Tag containment map as a JSON object: a job matches when its `tags`
    /// JSONB column contains every pair (`j.tags @> $tags`).
    pub tags: Option<Value>,
    /// Exact initiator id (`j.initiator_id = $initiator`).
    pub initiator: Option<Uuid>,
    /// Restrict to one organization (id).
    pub organization_id: Option<Uuid>,
    pub limit: i64,
    /// Opaque keyset cursor from a previous `next_cursor` (jobs arrive
    /// newest-first by queue sequence).
    pub after: Option<i64>,
}

/// `GET /provisioner-jobs` — page over the queue, newest first.
///
/// # Errors
///
/// 400 invalid filters, 401 unauthenticated, 403 organization filter the
/// caller cannot address, 503 database disconnected, 500 storage failure.
pub async fn list(
    State(state): State<AppState>,
    authz: Authorizer,
    raw: RawQuery,
) -> Result<Json<Page<Job>>, ApiError> {
    let db = pool(&state)?;
    let query = parse_list_query(raw.as_deref())?;
    if let Some(organization_id) = query.organization_id {
        require_job_org_read(&authz, organization_id)?;
    }

    let rows = sqlx::query(JOB_SELECT)
        .bind(query.organization_id)
        .bind(bound(&query.kind))
        .bind(bound(&query.status))
        .bind(query.after)
        .bind(query.limit + 1)
        .bind(None::<Uuid>)
        .bind(bound(&query.ids))
        .bind(query.tags)
        .bind(query.initiator)
        .fetch_all(db)
        .await
        .map_err(|error| internal("list provisioner jobs", &error))?;

    let has_more = i64::try_from(rows.len()).unwrap_or(i64::MAX) > query.limit;
    let online = online_daemons(db).await?;
    let cap = usize::try_from(query.limit).unwrap_or(usize::MAX);
    let mut items: Vec<Job> = Vec::new();
    // The cursor is the last row *examined*, not the last row the caller may
    // see: rows hidden by RBAC still consume their slot in the keyset, so a
    // hidden block in front of older visible rows must not strand the page.
    let mut last_scanned: Option<&PgRow> = None;
    for row in &rows {
        if items.len() >= cap {
            break;
        }
        last_scanned = Some(row);
        if !authz_can_read_job(&authz, row) {
            continue;
        }
        items.push(job_from_row(row, &online));
    }
    let next_cursor = has_more
        .then(|| last_scanned.map(|row| row.get::<i64, _>("queue_seq").to_string()))
        .flatten();
    Ok(Json(Page { items, next_cursor }))
}

/// `GET /provisioner-jobs/{job}` — one job with live queue position and
/// available workers. Invisible jobs answer 404 so the endpoint never
/// confirms existence across a grant boundary.
///
/// # Errors
///
/// 401 unauthenticated, 404 unknown or invisible job, 503 database
/// disconnected, 500 storage failure.
pub async fn detail(
    State(state): State<AppState>,
    authz: Authorizer,
    Path(job_id): Path<Uuid>,
) -> Result<Json<Job>, ApiError> {
    let db = pool(&state)?;
    let row = fetch_job(db, job_id).await?;
    if !authz_can_read_job(&authz, &row) {
        return Err(not_found());
    }
    let online = online_daemons(db).await?;
    Ok(Json(job_from_row(&row, &online)))
}

/// `POST|PATCH /provisioner-jobs/{job}/cancel` — cooperative cancellation.
///
/// A pending (unclaimed) job becomes `canceled` immediately; a claimed job
/// moves to `canceling` and stays there until its daemon observes the cancel
/// and reports terminal, matching the build and import cancel semantics.
/// `workspace_build` jobs pass two further gates before the mutation, on
/// pending jobs included (module docs): the **parent-workspace update
/// ceiling** — the `workspace:update` credential literal plus the RBAC
/// `workspace` update decision against the authoritative parent row
/// resolved from this job id (a visible job whose parent the caller may not
/// update refuses with the generic 403) — and the shared template cancel
/// policy: a running job on a template stored with
/// `allow_user_cancel_jobs = false` refuses non-owner-role actors with 403
/// and cancels nothing, and an unresolvable parent/build/template answers
/// 503 without touching the job. The handler takes the authenticated
/// context directly (instead of the [`Authorizer`] extractor alone) because
/// the workspace funnel needs the credential, not just its resolved grants.
///
/// # Errors
///
/// 401 unauthenticated, 403 visible job the caller may not update, whose
/// parent workspace the caller may not update, or whose template policy
/// forbids, 404 unknown or invisible job, 409 terminal or already canceled,
/// 503 parent workspace or policy unknown (fail-closed), 500 storage
/// failure.
pub async fn cancel(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(job_id): Path<Uuid>,
) -> Result<Json<Job>, ApiError> {
    let authz = Authorizer::from_context(&state, &auth).await?;
    let db = pool(&state)?;
    let row = fetch_job(db, job_id).await?;
    let organization_id: Uuid = row.get("organization_id");
    let visible = job_decision(&authz, Action::Read, job_id, organization_id);
    let cancellable = job_decision(&authz, Action::Update, job_id, organization_id);
    if !cancellable {
        // A caller who can read the job learns the mutation is refused;
        // anyone else gets the same answer as for a nonexistent id.
        return Err(if visible {
            ApiError::from(libredev_common::Error::forbidden(
                "You do not have permission to perform this action.",
            ))
        } else {
            not_found()
        });
    }
    let status = row.get::<&str, _>("status");
    let completed_at: Option<DateTime<Utc>> = row.get("completed_at");
    let canceled_at: Option<DateTime<Utc>> = row.get("canceled_at");
    cancel_job_guard(status, completed_at, canceled_at)?;
    // `workspace_build` gates: the last checks before the only mutation, on
    // the generic surface too (this route can target `workspace_build`
    // jobs). They can only further restrict what the `provisioner_job`
    // ceiling above already allowed, so existence hiding (404/403) and the
    // 409 state-machine order are unchanged. The parent workspace, its
    // owner, and the template resolve from authoritative rows keyed by this
    // job id, never from the caller; an unresolvable parent fails closed
    // (503), never canceling. Both ceilings — the parent `workspace` update
    // decision (Coder parity: its dbauthz cancel requires
    // `update workspace` on the parent) and the template policy — must pass
    // before the mutation, pending jobs included. A denied (or fail-closed)
    // caller never reaches `cancel_provisioner_job`, so a refusal stamps
    // nothing and notifies no daemon.
    if row.get::<&str, _>("job_type") == cancel_policy::WORKSPACE_BUILD_JOB_TYPE {
        let workspace = cancel_policy::resolve_build_workspace(db, job_id).await?;
        require_parent_workspace_update(db, &auth, &workspace).await?;
        cancel_policy::enforce_provisioner_job_cancel_policy(
            db,
            job_id,
            job_status_from_text(status),
            &workspace,
            authz.actor_id(),
            authz.is_deployment_owner(),
        )
        .await?;
    }
    cancel_provisioner_job(db, job_id).await?;
    let row = fetch_job(db, job_id).await?;
    // Cancellation is a security-relevant mutation of shared build
    // infrastructure. The cooperative cancel commits inside the provisioner
    // store, so the trail rides the recorder's standalone atomic write: the
    // audit row and its export queue entry commit on one transaction and the
    // dispatcher owns delivery.
    let mut event = AuditEvent::background(
        AuditAction::Stop,
        AuditResource::new(
            AuditResourceType::Other("provisioner_job".to_owned()),
            job_id.to_string(),
        )
        .with_target(row.get::<&str, _>("job_type")),
    )
    .with_organization(organization_id)
    .with_actor_id(authz.actor_id())
    .with_additional(json!({
        "status": row.get::<&str, _>("status"),
        "canceled": true,
    }));
    event.recompute_description();
    state.audit.record(&event).await.map_err(|error| {
        ApiError::from(
            libredev_common::Error::internal("The request could not be completed.")
                .with_detail(format!("record provisioner job cancel audit: {error}")),
        )
    })?;
    let online = online_daemons(db).await?;
    Ok(Json(job_from_row(&row, &online)))
}

async fn fetch_job(db: &PgPool, job_id: Uuid) -> Result<PgRow, ApiError> {
    sqlx::query(JOB_SELECT)
        .bind(None::<Uuid>)
        .bind(None::<Vec<String>>)
        .bind(None::<Vec<String>>)
        .bind(None::<i64>)
        .bind(1_i64)
        .bind(job_id)
        .bind(None::<Vec<Uuid>>)
        .bind(None::<Value>)
        .bind(None::<Uuid>)
        .fetch_optional(db)
        .await
        .map_err(|error| internal("fetch provisioner job", &error))?
        .ok_or_else(not_found)
}

/// The shared projection over the queue table. Queue stats mirror Coder's
/// `queue_size`/`queue_position`: pending jobs rank ahead human-first in
/// FIFO order; every other status reports 0/0. All filters bind through
/// `$n IS NULL OR` arms so the list and the by-id fetch share this one
/// static statement (no dynamic SQL anywhere): empty multi-value lists bind
/// `NULL` (never an empty array), and `tags` containment is exact JSONB
/// `@>` over the whole requested map.
const JOB_SELECT: &str = "SELECT j.id, j.organization_id, j.initiator_id, \
       j.job_type::text AS job_type, j.provisioner::text AS provisioner, \
       j.status::text AS status, j.error, j.error_code, j.created_at, j.started_at, \
       j.completed_at, j.canceled_at, j.state_file_id, j.tags, j.input, \
       j.logs_overflowed, j.queue_seq, \
       CASE WHEN j.status = 'pending' THEN ( \
           SELECT COUNT(*) FROM provisioner_jobs q \
           WHERE q.organization_id = j.organization_id \
             AND q.started_at IS NULL AND q.completed_at IS NULL AND q.canceled_at IS NULL \
       ) ELSE 0::bigint END AS queue_size, \
       CASE WHEN j.status = 'pending' THEN ( \
           SELECT COUNT(*) FROM provisioner_jobs q \
           WHERE q.organization_id = j.organization_id \
             AND q.started_at IS NULL AND q.completed_at IS NULL AND q.canceled_at IS NULL \
             AND q.id <> j.id \
             AND ( \
               (q.initiator_kind = 'human' AND j.initiator_kind = 'automation') \
               OR (q.initiator_kind = j.initiator_kind \
                   AND (q.created_at, q.queue_seq) < (j.created_at, j.queue_seq)) \
             ) \
       ) ELSE 0::bigint END AS queue_position \
FROM provisioner_jobs j \
WHERE ($1::uuid IS NULL OR j.organization_id = $1) \
  AND ($2::text[] IS NULL OR j.job_type::text = ANY($2)) \
  AND ($3::text[] IS NULL OR j.status::text = ANY($3)) \
  AND ($4::bigint IS NULL OR j.queue_seq < $4) \
  AND ($6::uuid IS NULL OR j.id = $6) \
  AND ($7::uuid[] IS NULL OR j.id = ANY($7)) \
  AND ($8::jsonb IS NULL OR j.tags @> $8::jsonb) \
  AND ($9::uuid IS NULL OR j.initiator_id = $9) \
ORDER BY j.queue_seq DESC \
LIMIT $5";

/// Parse one raw query string into [`ListQuery`]. Unknown keys are ignored
/// (matching the previous `Query<ListQuery>` extractor behavior); a scalar
/// key given twice is a validation error, and every list key accepts both
/// repeated parameters and comma-separated values.
fn parse_list_query(raw: Option<&str>) -> Result<ListQuery, ApiError> {
    let pairs: Vec<(String, String)> = raw
        .filter(|query| !query.is_empty())
        .map(|query| {
            url::form_urlencoded::parse(query.as_bytes())
                .into_owned()
                .collect()
        })
        .unwrap_or_default();
    let mut query = ListQuery::default();
    query.limit = parse_limit(scalar(&pairs, "limit")?.as_deref())?;
    query.after = match scalar(&pairs, "after")? {
        None => None,
        Some(raw) => Some(
            raw.parse::<i64>()
                .map_err(|_| validation("after", "expected a queue cursor"))?,
        ),
    };
    query.organization_id = match scalar(&pairs, "organization_id")? {
        None => None,
        Some(raw) => Some(
            Uuid::parse_str(&raw).map_err(|_| validation("organization_id", "expected a UUID"))?,
        ),
    };
    query.initiator = match scalar(&pairs, "initiator")? {
        None => None,
        Some(raw) => {
            Some(Uuid::parse_str(&raw).map_err(|_| validation("initiator", "expected a UUID"))?)
        }
    };
    query.kind = closed_set(&pairs, "kind", &KIND_FILTERS)?;
    query.status = closed_set(&pairs, "status", &STATUS_FILTERS)?;
    query.ids = ids_filter(&pairs)?;
    query.tags = tags_filter(&pairs)?;
    Ok(query)
}

/// All values the key carries, in wire order; occurrences, not just the
/// last one, are kept.
fn values_for<'a>(pairs: &'a [(String, String)], field: &str) -> Vec<&'a str> {
    pairs
        .iter()
        .filter(|(name, _)| name == field)
        .map(|(_, value)| value.as_str())
        .collect()
}

/// One scalar key: empty reads as absent, two occurrences are a 400
/// (mirroring the duplicate-field rejection the serde extractor used).
fn scalar(pairs: &[(String, String)], field: &str) -> Result<Option<String>, ApiError> {
    let mut values = values_for(pairs, field)
        .into_iter()
        .filter(|value| !value.is_empty());
    let first = values.next().map(str::to_owned);
    if values.next().is_some() {
        return Err(validation(field, "expected a single value"));
    }
    Ok(first)
}

/// Repeated/comma-separated values from a closed set, deduplicated in
/// first-seen order; empty segments read as absent.
fn closed_set(
    pairs: &[(String, String)],
    field: &str,
    accepted: &[&str],
) -> Result<Vec<String>, ApiError> {
    let mut values: Vec<String> = Vec::new();
    for raw in values_for(pairs, field) {
        for value in raw.split(',') {
            if value.is_empty() {
                continue;
            }
            let _ = clean_filter(field, Some(value), accepted)?;
            let value = value.to_owned();
            if !values.contains(&value) {
                values.push(value);
            }
        }
    }
    Ok(values)
}

/// Repeated/comma-separated UUIDs, deduplicated in first-seen order.
fn ids_filter(pairs: &[(String, String)]) -> Result<Vec<Uuid>, ApiError> {
    let mut ids: Vec<Uuid> = Vec::new();
    for raw in values_for(pairs, "ids") {
        for value in raw.split(',') {
            if value.is_empty() {
                continue;
            }
            let id = Uuid::parse_str(value)
                .map_err(|_| validation("ids", "expected comma-separated UUIDs"))?;
            if !ids.contains(&id) {
                ids.push(id);
            }
            if ids.len() > MAX_FILTER_VALUES {
                return Err(validation(
                    "ids",
                    format!("expected at most {MAX_FILTER_VALUES} ids"),
                ));
            }
        }
    }
    Ok(ids)
}

/// Repeated/comma-separated `name=value` pairs into a JSON object for the
/// `@>` containment bind. Values may themselves contain `=` (only the
/// first `=` splits); a key given twice must carry the same value.
fn tags_filter(pairs: &[(String, String)]) -> Result<Option<Value>, ApiError> {
    let mut tags: BTreeMap<String, String> = BTreeMap::new();
    for raw in values_for(pairs, "tags") {
        for item in raw.split(',') {
            if item.is_empty() {
                continue;
            }
            let (name, value) = item
                .split_once('=')
                .ok_or_else(|| validation("tags", "expected comma-separated name=value pairs"))?;
            if name.is_empty() || value.is_empty() {
                return Err(validation("tags", "expected non-empty name=value pairs"));
            }
            if let Some(seen) = tags.get(name)
                && seen != value
            {
                return Err(validation(
                    "tags",
                    "duplicate tag name with a different value",
                ));
            }
            tags.insert(name.to_owned(), value.to_owned());
            if tags.len() > MAX_FILTER_VALUES {
                return Err(validation(
                    "tags",
                    format!("expected at most {MAX_FILTER_VALUES} tags"),
                ));
            }
        }
    }
    if tags.is_empty() {
        return Ok(None);
    }
    Ok(Some(Value::Object(
        tags.into_iter().map(|(k, v)| (k, v.into())).collect(),
    )))
}

/// Empty multi-value lists bind `NULL` so the `$n IS NULL OR` arm opens;
/// an empty `ANY('{}')` would silently match nothing. The owned
/// `Option<Vec<T>>` is the shape sqlx encodes as array-or-SQL-`NULL`
/// (references do not implement the array `Type`/`Encode` pair).
fn bound<T: Clone>(values: &[T]) -> Option<Vec<T>> {
    (!values.is_empty()).then(|| values.to_vec())
}

fn clean_filter<'a>(
    field: &str,
    raw: Option<&'a str>,
    accepted: &[&str],
) -> Result<Option<&'a str>, ApiError> {
    match raw.filter(|value| !value.is_empty()) {
        None => Ok(None),
        Some(value) if accepted.contains(&value) => Ok(Some(value)),
        Some(_) => Err(validation(
            field,
            format!("expected one of: {}", accepted.join(", ")),
        )),
    }
}

fn parse_limit(raw: Option<&str>) -> Result<i64, ApiError> {
    match raw.filter(|raw| !raw.is_empty()) {
        None => Ok(DEFAULT_LIMIT),
        Some(raw) => {
            let parsed = raw
                .parse::<i64>()
                .map_err(|_| validation("limit", "expected an integer"))?;
            if parsed <= 0 || parsed > MAX_LIMIT {
                return Err(validation("limit", format!("expected 1..={MAX_LIMIT}")));
            }
            Ok(parsed)
        }
    }
}

fn job_resource(job_id: Uuid, organization_id: Uuid) -> Resource {
    Resource::new(resources::PROVISIONER_JOB)
        .with_id(job_id)
        .in_org(organization_id)
}

fn job_decision(authz: &Authorizer, action: Action, job_id: Uuid, organization_id: Uuid) -> bool {
    authz
        .decision(action, &job_resource(job_id, organization_id))
        .is_allow()
}

fn authz_can_read_job(authz: &Authorizer, row: &PgRow) -> bool {
    let id: Uuid = row.get("id");
    let organization_id: Uuid = row.get("organization_id");
    job_decision(authz, Action::Read, id, organization_id)
}

/// The organization-filter precheck: an explicit organization the caller
/// cannot address is an explicit 403 (rather than an empty page), matching
/// the quota surface and the neighboring daemon inventory. There is no
/// deployment-owner shortcut: the funnel is `authz.require` with the
/// credential scope attached, so a restricted owner PAT is refused exactly
/// like any other credential its scope does not cover, a site-level deny
/// outranks the injected owner wildcard, and a row-pinned allow-list answers
/// the organization-addressed question fail-closed (its pin addresses job
/// rows, not the organization). This checks the org-scoped job family
/// without an id.
fn require_job_org_read(authz: &Authorizer, organization_id: Uuid) -> Result<(), ApiError> {
    authz.require(
        Action::Read,
        &Resource::new(resources::PROVISIONER_JOB).in_org(organization_id),
    )
}

/// The generic route's parent-workspace update ceiling for `workspace_build`
/// jobs (gate-63's recorded ceiling gap, closed per main coordination):
/// Coder's dbauthz `CancelProvisionerJob` requires `update workspace` on the
/// build's parent inside the same call, and LibreDev's build surface already
/// requires it, so the generic queue API must not stay the weaker door. Two
/// parts, exactly the build surface's credential-scope contract: the
/// `workspace:update` credential literal (or `libredev:all`) first, then the
/// RBAC decision through the shared workspace funnel — roles ∩ the
/// credential's derived scope (plain scopes AND `resource:` allow-list, via
/// `workspaces::resolve_workspace_actor`) ∩ the workspace-owner floor —
/// evaluated against the authoritative parent row resolved from the
/// path-pinned job id, never from caller input. A generic provisioner token
/// therefore cannot bypass the workspace decision: without the literal, the
/// literal gate refuses; without the scope pair or with an allow-list that
/// does not pin this workspace, the engine intersection refuses.
///
/// A denial answers the route's canonical generic `403` (the same envelope
/// the `provisioner_job` ceiling uses): the job's existence was already
/// confirmed by that passed ceiling, so the parent check refuses, it never
/// re-hides. The workspace-owner floor keeps this ceiling no stricter than
/// the build route's for the same actor.
async fn require_parent_workspace_update(
    db: &PgPool,
    auth: &AuthContext,
    workspace: &cancel_policy::BuildWorkspaceFacts,
) -> Result<(), ApiError> {
    auth.require_scope("workspace:update")?;
    let resolved = workspaces::resolve_workspace_actor(db, auth).await?;
    let resource = Resource::new(resources::WORKSPACE)
        .with_id(workspace.id)
        .with_owner(workspace.owner_id)
        .in_org(workspace.organization_id)
        .with_acl(Acl::from_columns(&workspace.user_acl, &workspace.group_acl));
    if evaluate(&resolved.actor, &resolved.grants, Action::Update, &resource).is_allow() {
        return Ok(());
    }
    tracing::debug!(
        actor = %auth.user.id,
        workspace_id = %workspace.id,
        "provisioner job cancel refused by the parent workspace update ceiling"
    );
    Err(ApiError::from(libredev_common::Error::forbidden(
        "You do not have permission to perform this action.",
    )))
}

/// Online daemons grouped by organization, used to fill
/// `available_worker_ids` (daemons that could claim this job right now:
/// not offline and serving the job's provisioner kind).
struct OnlineDaemons(HashMap<Uuid, Vec<(Uuid, Vec<String>)>>);

async fn online_daemons(db: &PgPool) -> Result<OnlineDaemons, ApiError> {
    let rows = sqlx::query(
        "SELECT id, organization_id, provisioners::text[] AS kinds FROM provisioners \
         WHERE status <> 'offline'",
    )
    .fetch_all(db)
    .await
    .map_err(|error| internal("list online daemons", &error))?;
    let mut map: HashMap<Uuid, Vec<(Uuid, Vec<String>)>> = HashMap::new();
    for row in rows {
        map.entry(row.get("organization_id"))
            .or_default()
            .push((row.get("id"), row.get("kinds")));
    }
    Ok(OnlineDaemons(map))
}

fn job_from_row(row: &PgRow, online: &OnlineDaemons) -> Job {
    let organization_id: Uuid = row.get("organization_id");
    let provisioner: String = row.get("provisioner");
    let available_worker_ids = online
        .0
        .get(&organization_id)
        .map(|daemons| {
            daemons
                .iter()
                .filter(|(_, kinds)| kinds.iter().any(|kind| *kind == provisioner))
                .map(|(id, _)| *id)
                .collect()
        })
        .unwrap_or_default();
    Job {
        id: row.get("id"),
        organization_id,
        initiator_id: row.get("initiator_id"),
        kind: kind_from_text(row.get("job_type")),
        status: job_status_from_text(row.get("status")),
        error: none_if_empty(row.get::<&str, _>("error")),
        error_code: none_if_empty(row.get::<&str, _>("error_code")),
        created_at: row.get("created_at"),
        started_at: row.get("started_at"),
        completed_at: row.get("completed_at"),
        canceled_at: row.get("canceled_at"),
        // The baseline `state_file_id` column is nullable; plan/state bytes
        // are addressed by blob id only once the provisioner uploads them.
        file_id: row
            .get::<Option<Uuid>, _>("state_file_id")
            .unwrap_or(Uuid::nil()),
        tags: tags_from_value(&row.get::<Value, _>("tags")),
        queue_position: i32::try_from(row.get::<i64, _>("queue_position")).unwrap_or(i32::MAX),
        queue_size: i32::try_from(row.get::<i64, _>("queue_size")).unwrap_or(i32::MAX),
        input: input_from_value(&row.get::<Value, _>("input")),
        available_worker_ids,
        logs_overflowed: row.get("logs_overflowed"),
    }
}

fn kind_from_text(raw: &str) -> JobKind {
    match raw {
        "template_version_import" => JobKind::TemplateVersionImport,
        "workspace_build" => JobKind::WorkspaceBuild,
        "template_version_dry_run" => JobKind::TemplateVersionDryRun,
        _ => JobKind::Unknown,
    }
}

fn none_if_empty(raw: &str) -> Option<String> {
    (!raw.is_empty()).then(|| raw.to_owned())
}

fn input_from_value(value: &Value) -> JobInput {
    let uuid_field = |name: &str| {
        value
            .get(name)
            .and_then(Value::as_str)
            .and_then(|raw| Uuid::parse_str(raw).ok())
    };
    JobInput {
        template_version_id: uuid_field("template_version_id"),
        workspace_build_id: uuid_field("workspace_build_id"),
        error: value
            .get("error")
            .and_then(Value::as_str)
            .map(str::to_owned),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use libredev_types::jobs::JobStatus;

    fn ids(query: &str) -> Vec<Uuid> {
        parse_list_query(Some(query)).unwrap().ids
    }

    fn statuses(query: &str) -> Vec<String> {
        parse_list_query(Some(query)).unwrap().status
    }

    fn tags(query: &str) -> Option<Value> {
        parse_list_query(Some(query)).unwrap().tags
    }

    #[test]
    fn kind_and_status_filters_are_closed_sets() {
        assert_eq!(
            clean_filter("kind", Some("workspace_build"), &KIND_FILTERS).unwrap(),
            Some("workspace_build")
        );
        assert!(clean_filter("kind", Some("build"), &KIND_FILTERS).is_err());
        assert_eq!(
            clean_filter("status", Some("canceling"), &STATUS_FILTERS).unwrap(),
            Some("canceling")
        );
        assert!(clean_filter("status", Some("queued"), &STATUS_FILTERS).is_err());
        assert!(clean_filter("status", Some("unknown"), &STATUS_FILTERS).is_err());
        assert_eq!(clean_filter("kind", Some(""), &KIND_FILTERS).unwrap(), None);
        assert_eq!(clean_filter("kind", None, &KIND_FILTERS).unwrap(), None);
    }

    #[test]
    fn multi_status_and_kind_accept_repeats_and_commas_equivalently() {
        let repeated = statuses("status=pending&status=running");
        let comma = statuses("status=pending,running");
        let mixed = statuses("status=pending,,running&status=");
        assert_eq!(repeated, ["pending", "running"]);
        assert_eq!(comma, repeated);
        assert_eq!(mixed, repeated);
        // Repeats deduplicate in first-seen order; one value stays one value.
        assert_eq!(
            statuses("status=running&status=pending&status=running"),
            ["running", "pending"]
        );
        assert_eq!(statuses("status=pending"), ["pending"]);
        // Empty parameter reads as absent; an unknown member is a 400.
        assert!(statuses("status=").is_empty());
        assert!(statuses("status=pending,queued").is_err());
        assert_eq!(
            parse_list_query(Some("kind=workspace_build,template_version_import"))
                .unwrap()
                .kind,
            ["workspace_build", "template_version_import"]
        );
        assert!(parse_list_query(Some("kind=workspace_build,build")).is_err());
    }

    #[test]
    fn ids_accept_repeats_and_commas_and_reject_malformed_uuids() {
        let one = Uuid::now_v7();
        let two = Uuid::now_v7();
        assert_eq!(ids(&format!("ids={one}&ids={two}")), [one, two]);
        assert_eq!(ids(&format!("ids={one},{two}")), [one, two]);
        assert_eq!(
            ids(&format!("ids={one},{two}&ids={one},{two}")),
            [one, two],
            "duplicates collapse"
        );
        assert!(ids("ids=").is_empty());
        assert!(ids("ids=nonsense").is_err());
        assert!(ids(&format!("ids={one},soon")).is_err());
        let flood = vec![Uuid::now_v7(); MAX_FILTER_VALUES + 1]
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(",");
        assert!(ids(&format!("ids={flood}")).is_err());
    }

    #[test]
    fn tags_build_exact_containment_maps() {
        assert_eq!(tags("tags=region=eu").unwrap(), json!({"region": "eu"}));
        // Comma-separated pairs, repeated keys, and mixed forms build the
        // same map; values may themselves contain `=`.
        assert_eq!(
            tags("tags=region=eu,tier=gold").unwrap(),
            json!({"region": "eu", "tier": "gold"})
        );
        assert_eq!(
            tags("tags=region=eu&tags=tier=gold&tags=region=eu").unwrap(),
            json!({"region": "eu", "tier": "gold"})
        );
        assert_eq!(tags("tags=url=a=b").unwrap(), json!({"url": "a=b"}));
        // Duplicate names with conflicting values and malformed pairs 400;
        // an empty parameter reads as absent.
        assert!(tags("tags=region=eu&tags=region=us").is_err());
        assert!(tags("tags=nonsense").is_err());
        assert!(tags("tags=region=").is_err());
        assert!(tags("tags==eu").is_err());
        assert!(tags("tags=").unwrap().is_none());
        assert!(tags("no-tags-at-all").unwrap().is_none());
    }

    #[test]
    fn scalars_parse_uuids_and_refuse_duplicates() {
        let initiator = Uuid::now_v7();
        let organization = Uuid::now_v7();
        let query = parse_list_query(Some(&format!(
            "initiator={initiator}&organization_id={organization}"
        )))
        .unwrap();
        assert_eq!(query.initiator, Some(initiator));
        assert_eq!(query.organization_id, Some(organization));
        assert!(parse_list_query(Some("initiator=nonsense")).is_err());
        assert!(parse_list_query(Some("organization_id=nonsense")).is_err());
        // A scalar key twice is the duplicate-field 400 the serde extractor
        // used to answer, even when both occurrences are identical.
        assert!(
            parse_list_query(Some(&format!(
                "initiator={initiator}&initiator={initiator}"
            )))
            .is_err()
        );
        assert!(parse_list_query(Some("limit=5&limit=6")).is_err());
    }

    #[test]
    fn defaults_and_unknown_keys_are_ignored() {
        for raw in [None, Some(""), Some("unknown=1")] {
            let query = parse_list_query(raw).unwrap();
            assert_eq!(query.limit, DEFAULT_LIMIT);
            assert!(query.after.is_none());
            assert!(query.kind.is_empty() && query.status.is_empty());
            assert!(query.ids.is_empty() && query.tags.is_none());
            assert!(query.initiator.is_none() && query.organization_id.is_none());
        }
        let query = parse_list_query(Some("limit=7&after=42")).unwrap();
        assert_eq!(query.limit, 7);
        assert_eq!(query.after, Some(42));
        assert!(parse_list_query(Some("after=soon")).is_err());
    }

    #[test]
    fn empty_multi_lists_bind_null_never_empty_arrays() {
        assert_eq!(bound::<String>(&[]), None);
        assert_eq!(
            bound(&["pending".to_owned()]),
            Some(vec!["pending".to_owned()])
        );
    }

    #[test]
    fn empty_strings_are_none_and_uuids_parse() {
        assert_eq!(none_if_empty(""), None);
        assert_eq!(none_if_empty("boom").as_deref(), Some("boom"));
        let input = input_from_value(&serde_json::json!({
            "template_version_id": "018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a55",
            "workspace_build_id": "nonsense",
            "error": ""
        }));
        assert!(input.template_version_id.is_some());
        assert_eq!(input.workspace_build_id, None);
        assert_eq!(input.error.as_deref(), Some(""));
    }

    #[test]
    fn limit_bounds_match_the_page_cap() {
        assert_eq!(parse_limit(None).unwrap(), DEFAULT_LIMIT);
        assert!(parse_limit(Some("0")).is_err());
        assert!(parse_limit(Some("101")).is_err());
        assert_eq!(parse_limit(Some("100")).unwrap(), 100);
    }

    #[test]
    fn status_mapping_is_shared_with_the_daemon_inventory() {
        assert_eq!(job_status_from_text("pending"), JobStatus::Pending);
        assert_eq!(kind_from_text("workspace_build"), JobKind::WorkspaceBuild);
        assert_eq!(kind_from_text("nope"), JobKind::Unknown);
    }
}
