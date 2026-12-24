//! Weekly failed-workspace-build digest for template administrators.
//!
//! This is a SEPARATE digest worker, deliberately not another immediate
//! event: [`crate::notify::service`] keeps its one immediate
//! `workspace-build-failed` kind to the workspace owner untouched, and this
//! module adds the independent `weekly-failed-build-digest` kind (a
//! template-row per authorized administrator) on top of the same durable
//! ledger/inbox machinery.
//!
//! Posture (reports/weekly-failed-build-digest.md):
//!
//! - **HA-elected cadence.** One background task per replica; the weekly
//!   generation body runs only while this replica holds the session-advisory
//!   election [`LockSection::Leader("weekly-failed-build-digest")`]
//!   ([`crate::ha::leader`], spec 21 §2.6). Losing the term costs at most
//!   one skipped hourly tick — the durable anchor, not the clock, defines
//!   the window.
//! - **Durable last-generated state.** Migration 0057's
//!   `weekly_failed_build_digest_state` is the per-template cadence anchor.
//!   The anchor advance and every digest inbox row commit in the SAME
//!   transaction (autostop-reminder ledger posture from
//!   [`crate::notify::service::record_autostop_reminder`]), so a crashed or
//!   partitioned leader cannot duplicate a delivered window: the replay
//!   re-reads the committed anchor under `FOR UPDATE`, re-checks cadence,
//!   and skips.
//! - **Per-template statistics + bounded projection.** Exact failed-build
//!   and affected-workspace totals plus per-version counts, with at most
//!   [`WEEKLY_FAILED_BUILD_DIGEST_MAX_FAILURES_PER_VERSION`] failure rows
//!   per template version (newest first). Totals stay exact; `truncated`
//!   marks the bounded tail.
//! - **Organization-correct recipients.** Candidates are the template
//!   organization's active users (plus the template creator and deployment
//!   site owners); every candidate must pass the EXISTING template `update`
//!   authorization — the same engine seam the template control routes use
//!   (`Authz::resolve_user` + creator-owner floor grant + `evaluate`), never
//!   a reimplementation and never a broader permission.
//! - **Preference and pause gates.** The shared [`crate::notify::store`]
//!   gate runs before a recipient's row is written. A digest is time-bound,
//!   so a closed gate SKIPS that recipient (never queues it stale) — the
//!   same posture as the autostop reminder.
//!
//! Nothing here changes immediate notification behavior; the only shared
//! surface is the generic ledger/inbox writer and the generic template
//! catalog that already carry the new kind.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Duration as ChronoDuration, Utc};
use sqlx::PgPool;
use sqlx::Row as _;
use tokio::sync::watch;
use uuid::Uuid;

use libredev_db::coord::LockSection;
use libredev_types::notifications::{
    DigestBuildFailure, DigestVersionFailures, WeeklyFailedBuildDigest,
    WEEKLY_FAILED_BUILD_DIGEST_KIND, WEEKLY_FAILED_BUILD_DIGEST_MAX_FAILURES_PER_VERSION,
};

use crate::authorization::{
    Action, Acl, Authz, Grant, Level, Resource, evaluate, resources,
};
use crate::ha::leader::{LEADER_POLL, LeaderHandle};
use crate::notify::store;
use crate::users::SITE_ROLE_SENTINEL;
use crate::workspaces::store::TemplateRow;

/// The digest kind is the 0057 template name and the inbox `template_name`
/// filter; aliased here so the notify surface exports one canonical name.
pub const KIND_WEEKLY_FAILED_BUILD_DIGEST: &str = WEEKLY_FAILED_BUILD_DIGEST_KIND;

/// The election's stable singleton-job name (registry row
/// `leader:weekly-failed-build-digest`).
pub const DIGEST_LOCK_JOB: &str = "weekly-failed-build-digest";

/// How often any cadence decision is RE-checked. The per-template weekly
/// anchor, not this interval, decides delivery; a tick only asks the ledger.
pub const DIGEST_SWEEP_INTERVAL: Duration = Duration::from_secs(3_600);

/// The weekly cadence: a template's digest is generated at most once per
/// seven days, anchored on the durable last-generated time.
pub const WEEKLY_CADENCE: ChronoDuration = ChronoDuration::weeks(1);

/// The digest projection bound lives in `libredev-types` (wire contract);
/// re-exported for callers that want it from the server surface.
pub const MAX_FAILURES_PER_VERSION: i64 = WEEKLY_FAILED_BUILD_DIGEST_MAX_FAILURES_PER_VERSION;

/// Outcome of one guarded tick over the whole due set.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DigestTickOutcome {
    /// Templates whose digest rows were written and whose anchors advanced.
    pub digests_generated: usize,
    /// Recipients that passed both the template-`update` engine gate and
    /// the preference/pause gate across all generated digests.
    pub recipients_delivered: usize,
}

/// Start the weekly digest worker. The returned task owns one
/// [`LeaderHandle`] election and one hourly cadence tick; it generates work
/// only while this replica is the elected leader, and steps its lease down
/// when `shutdown` flips true or the sender is dropped. Boot registers this
/// alongside the notification dispatcher (`boot.rs`); the dispatcher loop
/// and every immediate path are untouched.
pub fn spawn(pool: PgPool, mut shutdown: watch::Receiver<bool>) -> tokio::task::JoinHandle<()> {
    let node = Uuid::now_v7();
    let leader = LeaderHandle::spawn(
        pool.clone(),
        LockSection::Leader(DIGEST_LOCK_JOB),
        node,
        LEADER_POLL,
        Arc::new(|_| Box::pin(async {})),
    );
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(DIGEST_SWEEP_INTERVAL);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                changed = shutdown.changed() => {
                    // A dropped sender is a shutdown signal too: the
                    // assembly is gone, so the lease must die with it.
                    if changed.is_err() || *shutdown.borrow() {
                        break;
                    }
                }
                _ = tick.tick() => {}
            }
            // Followers stay quiet; the durable anchor makes a skipped tick
            // lossless (the next leader generates from the last committed
            // window end, never from wall-clock assumptions).
            if !leader.is_leader() {
                continue;
            }
            match generate_due(&pool, node, leader.fencing_token(), Utc::now()).await {
                Ok(outcome) if outcome.digests_generated > 0 => {
                    tracing::info!(
                        digests = outcome.digests_generated,
                        recipients = outcome.recipients_delivered,
                        %node,
                        "weekly failed-build digest generated"
                    );
                }
                Ok(_) => {}
                Err(error) => {
                    tracing::warn!(%error, %node, "weekly failed-build digest tick failed");
                }
            }
        }
        leader.shutdown().await;
    })
}

/// One guarded generation pass: find every template whose durable anchor is
/// due and that has terminalized build failures in its window, then generate
/// each digest in its own ledger-anchored transaction. Public for the
/// cadence/idempotence tests; the spawned worker passes the leader's real
/// fencing token, and callers without a term pass `0` (the token is
/// observability only — the state-row lock is the race gate).
pub async fn generate_due(
    pool: &PgPool,
    node: Uuid,
    fencing_token: i64,
    now: DateTime<Utc>,
) -> Result<DigestTickOutcome, libredev_common::Error> {
    let horizon = now - WEEKLY_CADENCE;
    let rows = sqlx::query(
        "SELECT t.id
           FROM templates t
           LEFT JOIN weekly_failed_build_digest_state s ON s.template_id = t.id
          WHERE t.deleted_at IS NULL
            AND (s.last_generated_at IS NULL OR s.last_generated_at <= $1)
            AND EXISTS (
                SELECT 1
                  FROM workspace_builds b
                  JOIN provisioner_jobs j ON j.id = b.job_id
                  JOIN template_versions tv ON tv.id = b.template_version_id
                 WHERE tv.template_id = t.id
                   AND j.status = 'failed'
                   AND j.completed_at > COALESCE(s.last_generated_at, $2)
                   AND j.completed_at <= $3
            )
          ORDER BY t.id",
    )
    .bind(horizon)
    .bind(horizon)
    .bind(now)
    .fetch_all(pool)
    .await
    .map_err(|error| {
        libredev_common::Error::from_source("scan weekly digest due set", Box::new(error))
    })?;
    let mut outcome = DigestTickOutcome::default();
    for row in rows {
        let template_id: Uuid = row.try_get("id").map_err(|error| {
            libredev_common::Error::from_source("decode weekly digest due row", Box::new(error))
        })?;
        let generated = generate_one(pool, node, fencing_token, template_id, now).await?;
        outcome.digests_generated += usize::from(generated.is_some());
        outcome.recipients_delivered += generated.unwrap_or(0);
    }
    Ok(outcome)
}

/// Generate one template's digest inside one transaction: claim the ledger
/// row, re-check the cadence under `FOR UPDATE`, resolve the bounded
/// projection and the authorized, gate-passing recipients, write every
/// digest inbox row, and advance the anchor — all or nothing. Returns the
/// number of delivered recipients, or `None` when the template turned out
/// not to be due (benign: another term committed first, cadence not
/// elapsed, or no failures inside the re-checked window).
async fn generate_one(
    pool: &PgPool,
    node: Uuid,
    fencing_token: i64,
    template_id: Uuid,
    now: DateTime<Utc>,
) -> Result<Option<usize>, libredev_common::Error> {
    let mut tx = pool.begin().await.map_err(|error| {
        libredev_common::Error::from_source("begin weekly digest generation", Box::new(error))
    })?;
    // The claim row is the race ticket: two replicas (or a lagging ex-leader
    // that woke after its term) serialize here on the row lock, and the
    // loser re-reads a committed anchor that fails the due check.
    sqlx::query(
        "INSERT INTO weekly_failed_build_digest_state (template_id) VALUES ($1)
         ON CONFLICT (template_id) DO NOTHING",
    )
    .bind(template_id)
    .execute(&mut *tx)
    .await
    .map_err(|error| {
        libredev_common::Error::from_source("claim weekly digest ledger row", Box::new(error))
    })?;
    let anchor: Option<Option<DateTime<Utc>>> = sqlx::query_scalar(
        "SELECT last_generated_at FROM weekly_failed_build_digest_state
         WHERE template_id = $1 FOR UPDATE",
    )
    .bind(template_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|error| {
        libredev_common::Error::from_source("lock weekly digest ledger row", Box::new(error))
    })?;
    let last_generated = anchor.flatten();
    if !digest_is_due(last_generated, now) {
        tx.rollback().await.map_err(|error| {
            libredev_common::Error::from_source("release weekly digest claim", Box::new(error))
        })?;
        return Ok(None);
    }
    let (window_start, window_end) = digest_window(last_generated, now);
    let template = crate::workspaces::store::fetch_template(pool, template_id)
        .await?
        .ok_or_else(libredev_common::Error::not_found)?;
    let Some(digest) =
        template_digest_projection(pool, &template, window_start, window_end).await?
    else {
        // No failures inside the freshly re-checked window: nothing to
        // report and nothing to anchor. Rolling back also retracts the
        // claim row, keeping the table to genuinely-tracked templates.
        tx.rollback().await.map_err(|error| {
            libredev_common::Error::from_source("release empty weekly digest window", Box::new(error))
        })?;
        return Ok(None);
    };
    let title = render_digest_title(&digest);
    let content = render_digest_content(&digest);
    let params = serde_json::to_value(&digest).map_err(|error| {
        libredev_common::Error::from_source("encode weekly digest params", Box::new(error))
    })?;
    let mut delivered = 0usize;
    let mut wakes = Vec::new();
    for user_id in digest_recipients(pool, &template).await? {
        // Time-bound report: a paused notifier or an opted-out recipient is
        // SKIPPED, never queued to stale (same gate posture as the autostop
        // reminder; the gate itself is the shared `store::direct_delivery_state`).
        if store::direct_delivery_state(pool, user_id, KIND_WEEKLY_FAILED_BUILD_DIGEST).await?
            != libredev_notify::DeliveryState::Allowed
        {
            continue;
        }
        let dedupe_key = digest_dedupe_key(user_id, template_id, window_end);
        let Some(wake) = store::insert_inbox_in_tx(
            &mut tx,
            &store::DedupedInbox {
                user_id,
                kind: KIND_WEEKLY_FAILED_BUILD_DIGEST,
                title: &title,
                content: &content,
                params: params.clone(),
                targets: vec![template_id, template.organization_id],
                dedupe_key: &dedupe_key,
            },
        )
        .await?
        else {
            // Same window already delivered for this recipient (a replay
            // of THIS transaction's window): benign, counted as delivered.
            delivered += 1;
            continue;
        };
        wakes.push((user_id, wake));
        delivered += 1;
    }
    let failed_builds = i32::try_from(digest.failed_builds).unwrap_or(i32::MAX);
    sqlx::query(
        "UPDATE weekly_failed_build_digest_state
            SET window_start = $2, last_generated_at = $3, failed_builds = $4,
                generated_by = $5, fencing_token = $6, updated_at = now()
          WHERE template_id = $1",
    )
    .bind(template_id)
    .bind(window_start)
    .bind(window_end)
    .bind(failed_builds)
    .bind(node)
    .bind(fencing_token)
    .execute(&mut *tx)
    .await
    .map_err(|error| {
        libredev_common::Error::from_source("advance weekly digest anchor", Box::new(error))
    })?;
    tx.commit().await.map_err(|error| {
        libredev_common::Error::from_source("commit weekly digest", Box::new(error))
    })?;
    // Post-commit local re-wake (the in-transaction NOTIFY already rode
    // the commit): memory transports get the fanout exactly once per row.
    for (user_id, wake) in wakes {
        crate::realtime::wake::publish_local(
            &crate::realtime::Topic::notification(user_id),
            &crate::realtime::wake::notification(&wake),
        )
        .await;
    }
    Ok(Some(delivered))
}

/// Pure cadence decision: a template is due when it has never been
/// generated, or its committed anchor is at least a full week old. `now` is
/// caller-supplied so the boundary is testable without clock tricks.
#[must_use]
pub fn digest_is_due(last_generated_at: Option<DateTime<Utc>>, now: DateTime<Utc>) -> bool {
    match last_generated_at {
        None => true,
        Some(anchor) => now - anchor >= WEEKLY_CADENCE,
    }
}

/// The digest window for one generation: `(anchor, now]` inclusive of `now`
/// and exclusive of the anchor (the anchor was the previous window's end and
/// its failures were already reported). A first run looks back exactly one
/// cadence, so booting the worker never floods a digest with all of history.
#[must_use]
pub fn digest_window(
    last_generated_at: Option<DateTime<Utc>>,
    now: DateTime<Utc>,
) -> (DateTime<Utc>, DateTime<Utc>) {
    let start = last_generated_at.unwrap_or(now - WEEKLY_CADENCE);
    (start, now)
}

/// Stable per-window identity: the same template + recipient + window end
/// can only ever produce one ledger row (the unique `dedupe_key` index makes
/// the replay race-safe across replicas).
#[must_use]
pub fn digest_dedupe_key(user_id: Uuid, template_id: Uuid, window_end: DateTime<Utc>) -> String {
    format!(
        "{KIND_WEEKLY_FAILED_BUILD_DIGEST}:{template_id}:{user_id}:digest:{}",
        window_end.timestamp_micros()
    )
}

/// The deterministic title line of one digest row.
#[must_use]
pub fn render_digest_title(digest: &WeeklyFailedBuildDigest) -> String {
    format!(
        "Weekly failed-build digest: template {}",
        digest.template_name
    )
}

/// The deterministic body of one digest row. The line grammar is the site
/// digest detail view's parse contract (mirrored in
/// `site/src/lib/weekly-digest.ts`): summary lines first, then per-version
/// `Version {name}: {count} failed build(s)` headings with `- ` failure
/// entries, newest first.
#[must_use]
pub fn render_digest_content(digest: &WeeklyFailedBuildDigest) -> String {
    let mut lines = vec![
        format!(
            "Template {}: {} failed build(s) this week.",
            digest.template_name, digest.failed_builds
        ),
        format!(
            "Window {} to {}; {} version(s), {} workspace(s) affected.",
            digest.window_start.to_rfc3339(),
            digest.window_end.to_rfc3339(),
            digest.versions.len(),
            digest.workspaces_affected
        ),
    ];
    for version in &digest.versions {
        lines.push(format!(
            "Version {}: {} failed build(s)",
            version.version_name, version.failed_builds
        ));
        for failure in &version.failures {
            lines.push(format!(
                "- {} build #{} ({}, reason {}) at {}",
                failure.workspace_name,
                failure.build_number,
                failure.transition,
                failure.reason,
                failure.failed_at.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
            ));
        }
        if version.truncated {
            lines.push(format!(
                "- {} more failure(s) for this version omitted; the digest lists the {} most recent.",
                version.failed_builds - digest_listed_count(version) as i64,
                MAX_FAILURES_PER_VERSION
            ));
        }
    }
    lines.join("\n")
}

fn digest_listed_count(version: &DigestVersionFailures) -> usize {
    version.failures.len()
}

/// Exact totals plus the bounded per-version failure tail for one template
/// window. Returns `None` when the window holds no failed builds at all (no
/// digest is warranted and the anchor must not move).
async fn template_digest_projection(
    pool: &PgPool,
    template: &TemplateRow,
    window_start: DateTime<Utc>,
    window_end: DateTime<Utc>,
) -> Result<Option<WeeklyFailedBuildDigest>, libredev_common::Error> {
    let decode = |context: &'static str| {
        move |error: sqlx::Error| libredev_common::Error::from_source(context, Box::new(error))
    };
    let totals = sqlx::query(
        "SELECT count(*)::bigint AS failed_builds,
                count(DISTINCT b.workspace_id)::bigint AS workspaces_affected
           FROM workspace_builds b
           JOIN provisioner_jobs j ON j.id = b.job_id
           JOIN template_versions tv ON tv.id = b.template_version_id
          WHERE tv.template_id = $1
            AND j.status = 'failed'
            AND j.completed_at > $2 AND j.completed_at <= $3",
    )
    .bind(template.id)
    .bind(window_start)
    .bind(window_end)
    .fetch_one(pool)
    .await
    .map_err(decode("count weekly digest failures"))?;
    let failed_builds: i64 = totals.try_get("failed_builds").map_err(decode("decode digest totals"))?;
    if failed_builds == 0 {
        return Ok(None);
    }
    let workspaces_affected: i64 = totals
        .try_get("workspaces_affected")
        .map_err(decode("decode digest workspace totals"))?;
    let version_rows = sqlx::query(
        "SELECT tv.id AS version_id, tv.name AS version_name, count(*)::bigint AS failed_builds
           FROM workspace_builds b
           JOIN provisioner_jobs j ON j.id = b.job_id
           JOIN template_versions tv ON tv.id = b.template_version_id
          WHERE tv.template_id = $1
            AND j.status = 'failed'
            AND j.completed_at > $2 AND j.completed_at <= $3
          GROUP BY tv.id, tv.name
          ORDER BY failed_builds DESC, tv.name ASC, tv.id ASC",
    )
    .bind(template.id)
    .bind(window_start)
    .bind(window_end)
    .fetch_all(pool)
    .await
    .map_err(decode("group weekly digest versions"))?;
    let mut versions = Vec::with_capacity(version_rows.len());
    for row in &version_rows {
        let version_id: Uuid = row.try_get("version_id").map_err(decode("decode digest version id"))?;
        let version_name: String =
            row.try_get("version_name").map_err(decode("decode digest version name"))?;
        let version_failed: i64 = row
            .try_get("failed_builds")
            .map_err(decode("decode digest version totals"))?;
        let failure_rows = sqlx::query(
            "SELECT w.name AS workspace_name, b.build_number,
                    b.transition::text AS transition, b.reason::text AS reason,
                    j.completed_at
               FROM workspace_builds b
               JOIN provisioner_jobs j ON j.id = b.job_id
               JOIN workspaces w ON w.id = b.workspace_id
              WHERE b.template_version_id = $1
                AND j.status = 'failed'
                AND j.completed_at > $2 AND j.completed_at <= $3
              ORDER BY j.completed_at DESC, b.id DESC
              LIMIT $4",
        )
        .bind(version_id)
        .bind(window_start)
        .bind(window_end)
        .bind(MAX_FAILURES_PER_VERSION as i32)
        .fetch_all(pool)
        .await
        .map_err(decode("list weekly digest failures"))?;
        let mut failures = Vec::with_capacity(failure_rows.len());
        for failure in &failure_rows {
            failures.push(DigestBuildFailure {
                workspace_name: failure
                    .try_get("workspace_name")
                    .map_err(decode("decode digest failure workspace"))?,
                build_number: failure
                    .try_get("build_number")
                    .map_err(decode("decode digest failure build"))?,
                transition: failure
                    .try_get("transition")
                    .map_err(decode("decode digest failure transition"))?,
                reason: failure
                    .try_get("reason")
                    .map_err(decode("decode digest failure reason"))?,
                failed_at: failure
                    .try_get("completed_at")
                    .map_err(decode("decode digest failure time"))?,
            });
        }
        versions.push(DigestVersionFailures {
            version_id,
            version_name,
            failed_builds: version_failed,
            truncated: version_failed > failures.len() as i64,
            failures,
        });
    }
    Ok(Some(WeeklyFailedBuildDigest {
        template_id: template.id,
        template_name: template.name.clone(),
        organization_id: template.organization_id,
        window_start,
        window_end,
        failed_builds,
        workspaces_affected,
        versions,
    }))
}

/// Recipients of one template's digest: every candidate in the template's
/// tenant (plus the template creator and deployment site owners, who are
/// legitimately outside membership) that passes the EXISTING template
/// `update` authorization — the same engine seam as
/// `templates::control::authorize_template` (resolve roles → push the
/// creator-owner floor grant → `evaluate(Action::Update)` on the template
/// resource with its org and ACL facts). A read-only member and any foreign
/// principal are excluded here, exactly as the mutation route refuses them.
async fn digest_recipients(
    pool: &PgPool,
    template: &TemplateRow,
) -> Result<Vec<Uuid>, libredev_common::Error> {
    let candidates = sqlx::query(
        "SELECT u.id,
                EXISTS (
                    SELECT 1 FROM role_assignments ra
                    JOIN roles r ON r.id = ra.role_id
                     WHERE ra.user_id = u.id AND r.deleted_at IS NULL
                       AND ra.organization_id = $2 AND r.organization_id IS NULL
                       AND lower(r.name) = 'owner'
                ) AS site_owner
           FROM users u
          WHERE u.deleted_at IS NULL AND NOT u.is_system AND u.status = 'active'
            AND (
                EXISTS (
                    SELECT 1 FROM organization_members om
                     WHERE om.user_id = u.id AND om.organization_id = $1
                )
                OR u.id = $3
                OR EXISTS (
                    SELECT 1 FROM role_assignments ra
                    JOIN roles r ON r.id = ra.role_id
                     WHERE ra.user_id = u.id AND r.deleted_at IS NULL
                       AND ra.organization_id = $2 AND r.organization_id IS NULL
                       AND lower(r.name) = 'owner'
                )
            )
          ORDER BY u.id",
    )
    .bind(template.organization_id)
    .bind(SITE_ROLE_SENTINEL)
    .bind(template.created_by)
    .fetch_all(pool)
    .await
    .map_err(|error| {
        libredev_common::Error::from_source("load weekly digest candidates", Box::new(error))
    })?;
    let resource = Resource::new(resources::TEMPLATE)
        .with_id(template.id)
        .with_owner(template.created_by)
        .in_org(template.organization_id)
        .with_acl(Acl::from_columns(&template.user_acl, &template.group_acl));
    let authz = Authz::new(pool.clone());
    let mut resolved_cache: HashMap<Uuid, bool> = HashMap::new();
    let mut allowed = Vec::new();
    for candidate in &candidates {
        let user_id: Uuid = candidate.try_get("id").map_err(|error| {
            libredev_common::Error::from_source("decode digest candidate", Box::new(error))
        })?;
        let site_owner: bool = candidate.try_get("site_owner").map_err(|error| {
            libredev_common::Error::from_source("decode digest candidate owner flag", Box::new(error))
        })?;
        let allowed_for = match resolved_cache.get(&user_id) {
            Some(allowed) => *allowed,
            None => {
                let mut resolved = authz
                    .resolve_user(user_id, site_owner)
                    .await
                    .map_err(|error| {
                        libredev_common::Error::from_source(
                            "resolve weekly digest recipient grants",
                            Box::new(error),
                        )
                    })?;
                // The creator-owner floor the template control routes push
                // (explicit denies still win at the same level). The digest
                // acts for a session-authenticated principal, so the actor
                // carries no PAT scope ceiling — the same posture as a
                // cookie-authenticated update.
                resolved
                    .grants
                    .push(Grant::allow(Level::User, resources::TEMPLATE, "*", None));
                resolved.actor.scope = None;
                let allowed = evaluate(
                    &resolved.actor,
                    &resolved.grants,
                    Action::Update,
                    &resource,
                )
                .is_allow();
                resolved_cache.insert(user_id, allowed);
                allowed
            }
        };
        if allowed_for {
            allowed.push(user_id);
        }
    }
    Ok(allowed)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(offset_days: i64) -> DateTime<Utc> {
        DateTime::parse_from_rfc3339("2026-01-08T00:00:00Z")
            .expect("base")
            .with_timezone(&Utc)
            + ChronoDuration::days(offset_days)
    }

    #[test]
    fn first_run_is_due_and_looks_back_exactly_one_week() {
        let now = at(0);
        assert!(digest_is_due(None, now));
        let (start, end) = digest_window(None, now);
        assert_eq!(end, now);
        assert_eq!(start, now - WEEKLY_CADENCE);
    }

    #[test]
    fn weekly_cadence_boundary_is_inclusive_of_a_full_week() {
        let now = at(0);
        let exactly_a_week = now - WEEKLY_CADENCE;
        assert!(digest_is_due(Some(exactly_a_week), now));
        assert!(!digest_is_due(
            Some(exactly_a_week + ChronoDuration::seconds(1)),
            now
        ));
        assert!(digest_is_due(Some(exactly_a_week - ChronoDuration::seconds(1)), now));
        let (start, end) = digest_window(Some(exactly_a_week), now);
        // The anchor is the previous window end: exclusive start, inclusive
        // end, no gap and no overlap across consecutive digests.
        assert_eq!(start, exactly_a_week);
        assert_eq!(end, now);
    }

    #[test]
    fn dedupe_key_is_stable_per_window_and_scoped_per_recipient() {
        let template = Uuid::nil();
        let user = Uuid::max();
        let end = at(0);
        assert_eq!(
            digest_dedupe_key(user, template, end),
            digest_dedupe_key(user, template, end)
        );
        assert_ne!(
            digest_dedupe_key(user, template, end),
            digest_dedupe_key(Uuid::nil(), template, end)
        );
        assert_ne!(
            digest_dedupe_key(user, template, end),
            digest_dedupe_key(user, template, end + ChronoDuration::seconds(1))
        );
        assert!(digest_dedupe_key(user, template, end).starts_with(KIND_WEEKLY_FAILED_BUILD_DIGEST));
    }

    #[test]
    fn digest_projection_stays_bounded_and_rendering_is_deterministic() {
        let version = DigestVersionFailures {
            version_id: Uuid::nil(),
            version_name: "v2".to_owned(),
            failed_builds: MAX_FAILURES_PER_VERSION + 5,
            failures: (0..MAX_FAILURES_PER_VERSION)
                .map(|index| DigestBuildFailure {
                    workspace_name: format!("research-{index}"),
                    build_number: index as i32 + 1,
                    transition: "start".to_owned(),
                    reason: "initiator".to_owned(),
                    failed_at: at(0),
                })
                .collect(),
            truncated: true,
        };
        assert_eq!(
            version.failures.len() as i64,
            WEEKLY_FAILED_BUILD_DIGEST_MAX_FAILURES_PER_VERSION
        );
        let digest = WeeklyFailedBuildDigest {
            template_id: Uuid::nil(),
            template_name: "gpu".to_owned(),
            organization_id: Uuid::nil(),
            window_start: at(-7),
            window_end: at(0),
            failed_builds: MAX_FAILURES_PER_VERSION + 5,
            workspaces_affected: 10,
            versions: vec![version],
        };
        let content = render_digest_content(&digest);
        let again = render_digest_content(&digest);
        assert_eq!(content, again);
        // Summary lines, one version heading, ten bounded entries, and one
        // honest omission line — the totals never disagree with the bound.
        let lines: Vec<&str> = content.lines().collect();
        assert_eq!(lines[0], "Template gpu: 15 failed build(s) this week.");
        assert!(lines[2].starts_with("Version v2: 15 failed build(s)"));
        let entries = lines.iter().filter(|line| line.starts_with("- ")).count();
        assert_eq!(entries, 11); // 10 listed + 1 omission
        assert!(lines.last().expect("omission line").contains("5 more failure(s)"));
        assert!(render_digest_title(&digest).contains("gpu"));
    }
}
