//! `GET /provisioners`: the registered-daemon inventory.
//!
//! Rows come straight from the `provisioners` registry the daemon plane
//! maintains (registration upserts, heartbeat touches, stale sweeps), so the
//! list stays consistent with the `provisioners` section of
//! `/api/v1/health` without duplicating any state. `current_job` /
//! `previous_job` are read from the same `provisioner_jobs` rows the claim
//! loop leases through `worker_id`.
//!
//! Every row-level gate here is one [`Authorizer`] decision with the
//! credential's scope attached (spec 03: roles ∩ scope): the deployment
//! owner bit never short-circuits the check, so a restricted owner PAT sees
//! exactly its scope's projection and site/explicit denies keep hiding rows
//! from owners too.

use std::collections::{BTreeMap, HashMap};

use axum::Json;
use axum::extract::{Query, State};
use libredev_types::jobs::{JobRef, JobStatus as WireJobStatus};
use libredev_types::provisioners::{Provisioner, ProvisionerStatus, ProvisionerType};
use serde::Deserialize;
use serde_json::Value;
use sqlx::{PgPool, Row as _, postgres::PgRow};
use uuid::Uuid;

use crate::authorization::{Action, Authorizer, Resource, resources};
use crate::{ApiError, AppState};

use super::{internal, pool, validation};

/// Largest accepted `limit`; the registry is small, the cap bounds the
/// per-daemon job lookups regardless of what a client asks for.
const MAX_LIMIT: i64 = 200;
const DEFAULT_LIMIT: i64 = 50;

#[derive(Debug, Deserialize)]
pub struct ListQuery {
    /// Restrict the inventory to one organization (id).
    #[serde(default)]
    pub organization_id: Option<Uuid>,
    /// Exact daemon availability filter: `offline`, `idle`, or `busy`.
    #[serde(default)]
    pub status: Option<String>,
    /// Case-insensitive substring match on the daemon name.
    #[serde(default)]
    pub q: Option<String>,
    #[serde(default)]
    pub limit: Option<String>,
}

/// `GET /provisioners` — daemon inventory rows in name order.
///
/// # Errors
///
/// 400 invalid filters, 401 unauthenticated, 403 explicit organization the
/// caller cannot read, 503 database disconnected, 500 storage failure.
pub async fn list(
    State(state): State<AppState>,
    authz: Authorizer,
    query: Query<ListQuery>,
) -> Result<Json<Vec<Provisioner>>, ApiError> {
    let db = pool(&state)?;
    let organization_id = query.organization_id;
    let status = query.status.as_deref().filter(|status| !status.is_empty());
    if let Some(status) = status
        && !matches!(status, "offline" | "idle" | "busy")
    {
        return Err(validation("status", "expected offline, idle, or busy"));
    }
    let q = query.q.as_deref().filter(|needle| !needle.is_empty());
    let limit = parse_limit(query.limit.as_deref())?;
    if let Some(organization_id) = organization_id {
        require_organization_read(&authz, organization_id)?;
    }

    let rows = sqlx::query(
        "SELECT id, organization_id, name, key_id, version, api_version, \
                provisioners::text[] AS kinds, tags, status, last_seen_at, created_at \
         FROM provisioners \
         WHERE ($1::uuid IS NULL OR organization_id = $1) \
           AND ($2::text IS NULL OR status = $2) \
           AND ($3::text IS NULL OR name ILIKE '%' || $3 || '%') \
         ORDER BY name \
         LIMIT $4",
    )
    .bind(organization_id)
    .bind(status)
    .bind(q)
    .bind(limit)
    .fetch_all(db)
    .await
    .map_err(|error| internal("list provisioners", &error))?;

    // Same rule as `GET /organizations`: rows in organizations the caller
    // cannot read are filtered out, never counted or disclosed. There is no
    // deployment-owner shortcut here — the decision carries the credential
    // scope, so a full-scope owner rides the site wildcard while a pinned
    // or narrowly scoped owner PAT answers only its own projection, and an
    // explicit deny at a voting level hides rows from owners too.
    let mut daemons: Vec<Provisioner> = rows
        .iter()
        .filter(|row| {
            let row_org: Uuid = row.get("organization_id");
            authz
                .decision(
                    Action::Read,
                    &Resource::new(resources::ORGANIZATION)
                        .with_id(row_org)
                        .in_org(row_org),
                )
                .is_allow()
        })
        .map(provisioner_from_row)
        .collect();

    attach_current_jobs(db, &authz, &mut daemons).await?;
    Ok(Json(daemons))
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

/// The explicit `organization_id` precheck: an organization the caller
/// cannot read answers the canonical 403. No owner shortcut — the funnel is
/// `authz.require` with the credential scope attached, so a restricted
/// owner PAT is refused exactly like any other credential its scope does
/// not cover.
fn require_organization_read(authz: &Authorizer, organization_id: Uuid) -> Result<(), ApiError> {
    authz.require(
        Action::Read,
        &Resource::new(resources::ORGANIZATION)
            .with_id(organization_id)
            .in_org(organization_id),
    )
}

fn provisioner_from_row(row: &PgRow) -> Provisioner {
    let kinds: Vec<String> = row.get("kinds");
    Provisioner {
        id: row.get("id"),
        organization_id: row.get("organization_id"),
        name: row.get("name"),
        // Scoped-key rows store the `provisioner_keys.id`; PSK and
        // session-token daemons carry a namespaced identity string with no
        // key row, which reports as the nil uuid on the wire.
        key_id: Uuid::parse_str(row.get::<&str, _>("key_id")).unwrap_or(Uuid::nil()),
        version: row.get("version"),
        api_version: row.get("api_version"),
        kinds: kinds
            .iter()
            .map(|kind| match kind.as_str() {
                "terraform" => ProvisionerType::Terraform,
                _ => ProvisionerType::Unknown,
            })
            .collect(),
        tags: tags_from_value(&row.get::<Value, _>("tags")),
        status: Some(match row.get::<&str, _>("status") {
            "idle" => ProvisionerStatus::Idle,
            "busy" => ProvisionerStatus::Busy,
            _ => ProvisionerStatus::Offline,
        }),
        last_seen_at: row.get("last_seen_at"),
        current_job: None,
        previous_job: None,
        created_at: row.get("created_at"),
    }
}

pub(crate) fn tags_from_value(value: &Value) -> BTreeMap<String, String> {
    value
        .as_object()
        .map(|map| {
            map.iter()
                .filter_map(|(name, value)| {
                    value.as_str().map(|tag| (name.clone(), tag.to_owned()))
                })
                .collect()
        })
        .unwrap_or_default()
}

pub(crate) fn job_status_from_text(raw: &str) -> WireJobStatus {
    match raw {
        "pending" => WireJobStatus::Pending,
        "running" => WireJobStatus::Running,
        "succeeded" => WireJobStatus::Succeeded,
        "canceling" => WireJobStatus::Canceling,
        "canceled" => WireJobStatus::Canceled,
        "failed" => WireJobStatus::Failed,
        _ => WireJobStatus::Unknown,
    }
}

/// Fill `current_job` (the job whose lease the daemon still holds) and
/// `previous_job` (its most recent terminal job) from the queue table.
///
/// The attached jobs answer the *same* allowed set as the daemon rows: a
/// job's own `organization_id` must pass the caller's `read organization`
/// decision before it is disclosed. The claim plane pins leases to the
/// daemon's own organization, so same-org attachments ride the decision
/// that already admitted the daemon; a job row that names a foreign
/// organization (queue drift after an organization move) is withheld from
/// callers who cannot read that organization instead of leaking its id and
/// status through the daemon's row.
async fn attach_current_jobs(
    db: &PgPool,
    authz: &Authorizer,
    daemons: &mut [Provisioner],
) -> Result<(), ApiError> {
    if daemons.is_empty() {
        return Ok(());
    }
    let ids: Vec<Uuid> = daemons.iter().map(|daemon| daemon.id).collect();
    let active = sqlx::query(
        "SELECT worker_id, organization_id, id, status::text AS status FROM provisioner_jobs \
         WHERE worker_id = ANY($1) AND completed_at IS NULL",
    )
    .bind(&ids)
    .fetch_all(db)
    .await
    .map_err(|error| internal("daemon current jobs", &error))?;
    let previous = sqlx::query(
        "SELECT DISTINCT ON (worker_id) worker_id, organization_id, id, status::text AS status \
         FROM provisioner_jobs \
         WHERE worker_id = ANY($1) AND completed_at IS NOT NULL \
         ORDER BY worker_id, completed_at DESC",
    )
    .bind(&ids)
    .fetch_all(db)
    .await
    .map_err(|error| internal("daemon previous jobs", &error))?;

    // One decision per distinct job organization; a decision failure is
    // fail-closed by engine default (absent Allow is unauthorized).
    let mut org_read: HashMap<Uuid, bool> = HashMap::new();
    let job_disclosed = |row: &PgRow, org_read: &mut HashMap<Uuid, bool>| -> bool {
        let job_org: Uuid = row.get("organization_id");
        *org_read.entry(job_org).or_insert_with(|| {
            authz
                .decision(
                    Action::Read,
                    &Resource::new(resources::ORGANIZATION)
                        .with_id(job_org)
                        .in_org(job_org),
                )
                .is_allow()
        })
    };
    for daemon in daemons {
        daemon.current_job = active
            .iter()
            .find(|row| {
                row.get::<Option<Uuid>, _>("worker_id") == Some(daemon.id)
                    && job_disclosed(row, &mut org_read)
            })
            .map(job_ref_from_row);
        daemon.previous_job = previous
            .iter()
            .find(|row| {
                row.get::<Option<Uuid>, _>("worker_id") == Some(daemon.id)
                    && job_disclosed(row, &mut org_read)
            })
            .map(job_ref_from_row);
    }
    Ok(())
}

fn job_ref_from_row(row: &PgRow) -> JobRef {
    JobRef {
        id: row.get("id"),
        status: job_status_from_text(row.get::<&str, _>("status")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn job_status_text_maps_the_generated_column_domain() {
        assert_eq!(job_status_from_text("pending"), WireJobStatus::Pending);
        assert_eq!(job_status_from_text("canceling"), WireJobStatus::Canceling);
        assert_eq!(job_status_from_text("canceled"), WireJobStatus::Canceled);
        assert_eq!(job_status_from_text("nonsense"), WireJobStatus::Unknown);
    }

    #[test]
    fn tags_ignore_non_string_entries() {
        let value = serde_json::json!({"region": "eu", "count": 2});
        let tags = tags_from_value(&value);
        assert_eq!(tags.len(), 1);
        assert_eq!(tags.get("region").map(String::as_str), Some("eu"));
    }

    #[test]
    fn limit_rejects_out_of_range_and_bad_numbers() {
        assert_eq!(parse_limit(None).unwrap(), DEFAULT_LIMIT);
        assert_eq!(parse_limit(Some("")).unwrap(), DEFAULT_LIMIT);
        assert_eq!(parse_limit(Some("10")).unwrap(), 10);
        assert!(parse_limit(Some("0")).is_err());
        assert!(parse_limit(Some("201")).is_err());
        assert!(parse_limit(Some("ten")).is_err());
    }
}
