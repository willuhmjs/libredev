//! Real-Postgres tests for the weekly failed-build digest worker
//! (`libredev_server::notify::report`, reports/weekly-failed-build-digest.md,
//! migration 0057). Coverage: first-run handling, the weekly cadence on the
//! durable anchor, HA election exclusivity, per-template/per-version
//! statistics with the ten-failures-per-version bounded projection,
//! organization-correct recipients gated by the template `update` engine
//! seam, preference and pause gates, durable last-generated idempotence
//! (no duplicate digest across races or leader restarts), and the 0057
//! down-mirror rollback.
//!
//! Harness follows `notify_pg.rs` (`TestPg` + full bundled chain), but drives
//! the worker seam directly: the digest is a background report, not an HTTP
//! surface. Failed builds are seeded the honest way — a `workspace_builds`
//! row whose `provisioner_jobs` row carries a terminal `error`, exactly what
//! the build projector's failure branch leaves behind.

use libredev_db::{FreshDb, MigrateDirection, TestPg, bundled_migrations, migrate};
use libredev_server::ha::leader::LeaderHandle;
use libredev_server::notify::{KIND_WEEKLY_FAILED_BUILD_DIGEST, report};
use sqlx::{PgPool, Row as _};
use sqlx::postgres::PgPoolOptions;
use std::sync::Arc;
use std::time::Duration;
use uuid::Uuid;

/// Stable digest template id seeded by migration 0057.
const DIGEST_TEMPLATE_ID: &str = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";

async fn fresh_pool(tag: &str) -> Option<(TestPg, FreshDb, PgPool)> {
    let Some(pg) = TestPg::start_or_skip()
        .await
        .expect("classify test Postgres availability")
    else {
        eprintln!("SKIP {tag}: Postgres is unavailable");
        return None;
    };
    let fresh = pg.fresh_db(tag).await.expect("fresh database");
    let pool = PgPoolOptions::new()
        .max_connections(12)
        .connect(&fresh.url)
        .await
        .expect("connect pool");
    let migrations = bundled_migrations().expect("load migrations");
    let outcome = migrate(&pool, &migrations, MigrateDirection::Up)
        .await
        .expect("migrate");
    assert_eq!(outcome.applied.len(), migrations.len());
    Some((pg, fresh, pool))
}

// ---------------------------------------------------------------------------
// Seeding helpers (no FKs in this schema; ids are minted by the test).
// ---------------------------------------------------------------------------

async fn seed_org(pool: &PgPool) -> Uuid {
    let id = Uuid::now_v7();
    sqlx::query("INSERT INTO organizations (id, name) VALUES ($1, $2)")
        .bind(id)
        .bind(format!("org-{id}"))
        .execute(pool)
        .await
        .expect("seed org");
    id
}

#[allow(clippy::too_many_arguments)]
async fn seed_user(
    pool: &PgPool,
    username: &str,
    status: &str,
    is_system: bool,
    org: Option<Uuid>,
) -> Uuid {
    let id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO users (id, username, email, status, is_system)
         VALUES ($1, $2, $3, $4::user_status, $5)",
    )
    .bind(id)
    .bind(username)
    .bind(format!("{username}@example.com"))
    .bind(status)
    .bind(is_system)
    .execute(pool)
    .await
    .expect("seed user");
    if let Some(org) = org {
        sqlx::query("INSERT INTO organization_members (user_id, organization_id) VALUES ($1, $2)")
            .bind(id)
            .bind(org)
            .execute(pool)
            .await
            .expect("seed membership");
    }
    id
}

/// Grant `level`/`action` on `template` through a fresh role assigned to
/// `user` in `org` (site roles pass `org = None` and land on the
/// `SITE_ROLE_SENTINEL` assignment scope, like the seeded owner role).
async fn grant_template_action(
    pool: &PgPool,
    user: Uuid,
    org: Option<Uuid>,
    level: &str,
    action: &str,
    role_name: &str,
) {
    let role_id = Uuid::now_v7();
    sqlx::query("INSERT INTO roles (id, organization_id, name) VALUES ($1, $2, $3)")
        .bind(role_id)
        .bind(org)
        .bind(role_name)
        .execute(pool)
        .await
        .expect("seed role");
    sqlx::query(
        "INSERT INTO role_grants (role_id, level, effect, resource_type, action)
         VALUES ($1, $2, 'allow', 'template', $3)",
    )
    .bind(role_id)
    .bind(level)
    .bind(action)
    .execute(pool)
    .await
    .expect("seed grant");
    sqlx::query(
        "INSERT INTO role_assignments (role_id, user_id, organization_id)
         VALUES ($1, $2, COALESCE($3, $4))",
    )
    .bind(role_id)
    .bind(user)
    .bind(org)
    .bind(<Uuid as uuid::Uuid>::nil())
    .execute(pool)
    .await
    .expect("seed assignment");
}

struct TemplateSeed {
    template_id: Uuid,
    version_ids: Vec<Uuid>,
}

async fn seed_template(
    pool: &PgPool,
    org: Uuid,
    creator: Uuid,
    name: &str,
    versions: usize,
) -> TemplateSeed {
    let template_id = Uuid::now_v7();
    let mut version_ids = Vec::new();
    let mut active = None;
    for index in 1..=versions {
        let version_id = Uuid::now_v7();
        let import_job = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO provisioner_jobs
                 (id, organization_id, initiator_id, job_type, provisioner, input, completed_at)
             VALUES ($1, $2, $2, 'template_version_import', 'terraform', '{}'::jsonb, now())",
        )
        .bind(import_job)
        .bind(org)
        .execute(pool)
        .await
        .expect("seed import job");
        sqlx::query(
            "INSERT INTO template_versions
                 (id, template_id, organization_id, name, created_by, import_job_id, source_file_id)
             VALUES ($1, $2, $3, $4, $5, $6, $7)",
        )
        .bind(version_id)
        .bind(template_id)
        .bind(org)
        .bind(format!("v{index}"))
        .bind(creator)
        .bind(import_job)
        .bind(Uuid::now_v7())
        .execute(pool)
        .await
        .expect("seed version");
        if active.is_none() {
            active = Some(version_id);
        }
        version_ids.push(version_id);
    }
    sqlx::query(
        "INSERT INTO templates
             (id, organization_id, name, provisioner, active_version_id, created_by)
         VALUES ($1, $2, $3, 'terraform', $4, $5)",
    )
    .bind(template_id)
    .bind(org)
    .bind(name)
    .bind(active)
    .bind(creator)
    .execute(pool)
    .await
    .expect("seed template");
    TemplateSeed {
        template_id,
        version_ids,
    }
}

async fn seed_workspace(pool: &PgPool, org: Uuid, template_id: Uuid, owner: Uuid, name: &str) -> Uuid {
    let id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO workspaces (id, organization_id, owner_id, name, template_id)
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(id)
    .bind(org)
    .bind(owner)
    .bind(name)
    .bind(template_id)
    .execute(pool)
    .await
    .expect("seed workspace");
    id
}

/// Seed a terminalized FAILED build: `workspace_builds` + its
/// `provisioner_jobs` row carrying a non-empty `error` at `completed_at`
/// (the generated `status` column then reads `failed`).
#[allow(clippy::too_many_arguments)]
async fn seed_failed_build(
    pool: &PgPool,
    org: Uuid,
    workspace_id: Uuid,
    version_id: Uuid,
    build_number: i32,
    initiator: Uuid,
    transition: &str,
    reason: &str,
    completed_at: chrono::DateTime<chrono::Utc>,
) {
    let job_id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO provisioner_jobs
             (id, organization_id, initiator_id, job_type, provisioner, input,
              started_at, completed_at, error)
         VALUES ($1, $2, $3, 'workspace_build', 'terraform', '{}'::jsonb,
                 $4 - interval '1 minute', $4, 'provisioner exploded')",
    )
    .bind(job_id)
    .bind(org)
    .bind(initiator)
    .bind(completed_at)
    .execute(pool)
    .await
    .expect("seed failed job");
    sqlx::query(
        "INSERT INTO workspace_builds
             (id, workspace_id, template_version_id, build_number, transition,
              initiator_id, reason, job_id)
         VALUES ($1, $2, $3, $4, $5::workspace_transition, $6, $7::build_reason, $8)",
    )
    .bind(Uuid::now_v7())
    .bind(workspace_id)
    .bind(version_id)
    .bind(build_number)
    .bind(transition)
    .bind(initiator)
    .bind(reason)
    .bind(job_id)
    .execute(pool)
    .await
    .expect("seed failed build");
}

async fn digest_rows(pool: &PgPool) -> Vec<(Uuid, String, String, Vec<Uuid>)> {
    let rows = sqlx::query(
        "SELECT user_id, title, content, targets FROM inbox_notifications
          WHERE template_name = $1 ORDER BY created_at, user_id",
    )
    .bind(KIND_WEEKLY_FAILED_BUILD_DIGEST)
    .fetch_all(pool)
    .await
    .expect("read digest rows");
    rows.iter()
        .map(|row| {
            (
                row.try_get::<Uuid, _>("user_id").expect("user"),
                row.try_get::<String, _>("title").expect("title"),
                row.try_get::<String, _>("content").expect("content"),
                row.try_get::<Vec<Uuid>, _>("targets").expect("targets"),
            )
        })
        .collect()
}

async fn anchor(pool: &PgPool, template_id: Uuid) -> Option<(Option<chrono::DateTime<chrono::Utc>>, Option<chrono::DateTime<chrono::Utc>>, i32)> {
    let row = sqlx::query(
        "SELECT window_start, last_generated_at, failed_builds
           FROM weekly_failed_build_digest_state WHERE template_id = $1",
    )
    .bind(template_id)
    .fetch_optional(pool)
    .await
    .expect("read anchor");
    Some(row.map(|row| {
        (
            row.try_get("window_start").expect("window_start"),
            row.try_get("last_generated_at").expect("last_generated_at"),
            row.try_get("failed_builds").expect("failed_builds"),
        )
    }))
}

fn day() -> chrono::Duration {
    chrono::Duration::days(1)
}

/// Wall-clock `now` truncated to microseconds. Postgres `timestamptz`
/// ROUNDS to microsecond on bind, so a raw `Utc::now()` (sub-microsecond
/// nanos) could differ from the stored window end by <1us and fail the
/// exact-equality anchor assertions; truncating once up front keeps every
/// `window_end == Some(now)` style assert stable.
fn now_micros() -> chrono::DateTime<chrono::Utc> {
    let now = now_micros();
    chrono::DateTime::from_timestamp_micros(now.timestamp_micros()).expect("in range")
}

// ---------------------------------------------------------------------------
// First-run handling + durable anchor + no duplicate digests
// ---------------------------------------------------------------------------

#[tokio::test]
async fn first_run_digests_the_past_week_only_and_stamps_the_anchor() {
    let Some((_pg, _fresh, pool)) = fresh_pool("digest-first-run").await else {
        return;
    };
    let org = seed_org(&pool).await;
    let creator = seed_user(&pool, "ada", "active", false, Some(org)).await;
    let template = seed_template(&pool, org, creator, "gpu", 1).await;
    let workspace = seed_workspace(&pool, org, template.template_id, creator, "research").await;
    let now = now_micros();
    // Inside the first-run lookback (one cadence), and outside it: the
    // very first digest must never flood a fresh worker with all history.
    seed_failed_build(&pool, org, workspace, template.version_ids[0], 1, creator, "start", "initiator", now - day() * 2).await;
    seed_failed_build(&pool, org, workspace, template.version_ids[0], 2, creator, "start", "initiator", now - day() * 9).await;

    let outcome = report::generate_due(&pool, Uuid::now_v7(), 1, now)
        .await
        .expect("first run");
    assert_eq!(outcome.digests_generated, 1);
    assert_eq!(outcome.recipients_delivered, 1);

    let rows = digest_rows(&pool).await;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].0, creator);
    assert!(rows[0].1.contains("gpu"));
    assert_eq!(rows[0].3, vec![template.template_id, org]);
    // Exactly the one in-window failure is reported.
    assert_eq!(rows[0].2.matches("build #").count(), 1);

    let (window_start, window_end, failed_builds) = anchor(&pool, template.template_id)
        .await
        .expect("anchor row")
        .expect("first-run anchor");
    assert_eq!(window_end, Some(now));
    assert_eq!(window_start, Some(now - report::WEEKLY_CADENCE));
    assert_eq!(failed_builds, 1);

    // Durable idempotence: replays at the same instant and mid-week
    // replays generate nothing — the anchor, not the clock, decides.
    let replay = report::generate_due(&pool, Uuid::now_v7(), 2, now)
        .await
        .expect("replay");
    assert_eq!(replay.digests_generated, 0);
    let later = report::generate_due(&pool, Uuid::now_v7(), 2, now + day() * 3)
        .await
        .expect("mid-week");
    assert_eq!(later.digests_generated, 0);
    assert_eq!(digest_rows(&pool).await.len(), 1);
}

#[tokio::test]
async fn weekly_cadence_reopens_the_window_at_the_committed_anchor() {
    let Some((_pg, _fresh, pool)) = fresh_pool("digest-cadence").await else {
        return;
    };
    let org = seed_org(&pool).await;
    let creator = seed_user(&pool, "ada", "active", false, Some(org)).await;
    let template = seed_template(&pool, org, creator, "gpu", 1).await;
    let workspace = seed_workspace(&pool, org, template.template_id, creator, "research").await;
    let first = now_micros();
    seed_failed_build(&pool, org, workspace, template.version_ids[0], 1, creator, "start", "initiator", first - day()).await;
    report::generate_due(&pool, Uuid::now_v7(), 1, first)
        .await
        .expect("first digest");

    // A new failure inside the week must NOT trigger an early digest...
    let mid = first + day() * 6;
    seed_failed_build(&pool, org, workspace, template.version_ids[0], 2, creator, "start", "initiator", first + day() * 2).await;
    let early = report::generate_due(&pool, Uuid::now_v7(), 2, mid)
        .await
        .expect("six-day tick");
    assert_eq!(early.digests_generated, 0);

    // ...but the next due run picks it up, and the window opens exactly at
    // the previous committed end: no gap, no overlap.
    let due_at = first + report::WEEKLY_CADENCE + chrono::Duration::seconds(1);
    let second = report::generate_due(&pool, Uuid::now_v7(), 3, due_at)
        .await
        .expect("weekly tick");
    assert_eq!(second.digests_generated, 1);
    let (window_start, window_end, _) = anchor(&pool, template.template_id)
        .await
        .expect("anchor row")
        .expect("second anchor");
    assert_eq!(window_start, Some(first));
    assert_eq!(window_end, Some(due_at));
    let rows = digest_rows(&pool).await;
    assert_eq!(rows.len(), 2);
    // The second digest reports only the post-anchor failure.
    assert!(rows[1].2.contains("build #2"));
    assert!(!rows[1].2.contains("build #1"));
}

#[tokio::test]
async fn due_templates_without_failures_leave_the_ledger_untouched() {
    let Some((_pg, _fresh, pool)) = fresh_pool("digest-empty").await else {
        return;
    };
    let org = seed_org(&pool).await;
    let creator = seed_user(&pool, "ada", "active", false, Some(org)).await;
    // First run generates; then no failures occur for the next window.
    let template = seed_template(&pool, org, creator, "gpu", 1).await;
    let workspace = seed_workspace(&pool, org, template.template_id, creator, "research").await;
    let first = now_micros();
    seed_failed_build(&pool, org, workspace, template.version_ids[0], 1, creator, "start", "initiator", first - day()).await;
    report::generate_due(&pool, Uuid::now_v7(), 1, first)
        .await
        .expect("first digest");
    let second = first + report::WEEKLY_CADENCE + chrono::Duration::seconds(1);
    let outcome = report::generate_due(&pool, Uuid::now_v7(), 2, second)
        .await
        .expect("empty second window");
    // The due-set EXISTS probe never even claims: nothing was generated and
    // the anchor still names the FIRST window.
    assert_eq!(outcome.digests_generated, 0);
    let (window_end, _, _) = anchor(&pool, template.template_id)
        .await
        .expect("anchor row")
        .expect("anchor");
    assert_eq!(window_end, Some(first));
    assert_eq!(digest_rows(&pool).await.len(), 1);
}

#[tokio::test]
async fn racing_generations_deliver_exactly_one_digest_per_recipient() {
    let Some((_pg, _fresh, pool)) = fresh_pool("digest-race").await else {
        return;
    };
    let org = seed_org(&pool).await;
    let creator = seed_user(&pool, "ada", "active", false, Some(org)).await;
    let template = seed_template(&pool, org, creator, "gpu", 1).await;
    let workspace = seed_workspace(&pool, org, template.template_id, creator, "research").await;
    let now = now_micros();
    seed_failed_build(&pool, org, workspace, template.version_ids[0], 1, creator, "start", "initiator", now - day()).await;
    // Two would-be leaders (a stale ex-term plus the current one) at the
    // same instant: the state-row lock serializes them, the loser's due
    // re-check skips. One digest, one anchor advance.
    let (left, right) = tokio::join!(
        report::generate_due(&pool, Uuid::now_v7(), 1, now),
        report::generate_due(&pool, Uuid::now_v7(), 2, now)
    );
    let generated =
        left.expect("left").digests_generated + right.expect("right").digests_generated;
    assert_eq!(generated, 1);
    assert_eq!(digest_rows(&pool).await.len(), 1);
}

// ---------------------------------------------------------------------------
// HA election
// ---------------------------------------------------------------------------

#[tokio::test]
async fn the_digest_election_holds_exactly_one_term_holder() {
    let Some((_pg, _fresh, pool)) = fresh_pool("digest-election").await else {
        return;
    };
    let section = libredev_db::coord::LockSection::Leader(report::DIGEST_LOCK_JOB);
    let first_node = Uuid::now_v7();
    let second_node = Uuid::now_v7();
    let first = LeaderHandle::spawn(
        pool.clone(),
        section,
        first_node,
        Duration::from_millis(50),
        Arc::new(|_| Box::pin(async {})),
    );
    let second = LeaderHandle::spawn(
        pool.clone(),
        section,
        second_node,
        Duration::from_millis(50),
        Arc::new(|_| Box::pin(async {})),
    );
    // Exactly one holder while both contest...
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        if first.is_leader() ^ second.is_leader() {
            break;
        }
        assert!(
            !(first.is_leader() && second.is_leader()),
            "both replicas may not hold the digest term"
        );
        assert!(tokio::time::Instant::now() < deadline, "no replica won the term");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let holder = if first.is_leader() { first_node } else { second_node };
    let recorded = libredev_server::ha::leader::recorded_leader(&pool, section)
        .await
        .expect("registry read")
        .expect("registry row");
    assert_eq!(recorded.holder, holder);
    // ...and the term hands over when the holder goes away (the crashed-
    // leader path: the session lock dies with the connection).
    drop(first);
    drop(second);
    let survivor = LeaderHandle::spawn(
        pool.clone(),
        section,
        Uuid::now_v7(),
        Duration::from_millis(50),
        Arc::new(|_| Box::pin(async {})),
    );
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while !survivor.is_leader() {
        assert!(tokio::time::Instant::now() < deadline, "the term never reopened");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    survivor.shutdown().await;
}

// ---------------------------------------------------------------------------
// Per-template statistics + bounded projection
// ---------------------------------------------------------------------------

#[tokio::test]
async fn statistics_group_per_version_and_the_projection_is_bounded_at_ten() {
    let Some((_pg, _fresh, pool)) = fresh_pool("digest-stats").await else {
        return;
    };
    let org = seed_org(&pool).await;
    let creator = seed_user(&pool, "ada", "active", false, Some(org)).await;
    let template = seed_template(&pool, org, creator, "gpu", 2).await;
    let other_org = seed_org(&pool).await;
    let other_creator = seed_user(&pool, "bob", "active", false, Some(other_org)).await;
    let other = seed_template(&pool, other_org, other_creator, "other", 1).await;
    let now = now_micros();
    // 12 failures on v1 across two workspaces, 3 on v2 in three solo
    // workspaces (names stay unique per owner: the partial unique index
    // `workspaces_owner_name_active` forbids reuse).
    let alpha = seed_workspace(&pool, org, template.template_id, creator, "alpha").await;
    let beta = seed_workspace(&pool, org, template.template_id, creator, "beta").await;
    for index in 1..=12 {
        seed_failed_build(
            &pool,
            org,
            if index % 2 == 0 { beta } else { alpha },
            template.version_ids[0],
            index,
            creator,
            "start",
            "initiator",
            now - chrono::Duration::seconds(i64::from(index)),
        )
        .await;
    }
    for index in 1..=3 {
        let workspace =
            seed_workspace(&pool, org, template.template_id, creator, &format!("solo-{index}")).await;
        seed_failed_build(
            &pool, org, workspace, template.version_ids[1], 10 + index, creator, "stop",
            "autostop", now - chrono::Duration::seconds(i64::from(index) * 30),
        )
        .await;
    }
    // A failure on the OTHER template proves per-template scoping.
    let other_workspace =
        seed_workspace(&pool, other_org, other.template_id, other_creator, "elsewhere").await;
    seed_failed_build(&pool, other_org, other_workspace, other.version_ids[0], 1, other_creator, "start", "initiator", now - day()).await;

    let outcome = report::generate_due(&pool, Uuid::now_v7(), 1, now)
        .await
        .expect("generate");
    assert_eq!(outcome.digests_generated, 2);
    let rows = digest_rows(&pool).await;
    assert_eq!(rows.len(), 2);

    let message = sqlx::query(
        "SELECT payload FROM notification_messages
          WHERE payload->>'template_id' = $1 AND method = 'inbox'",
    )
    .bind(template.template_id.to_string())
    .fetch_one(&pool)
    .await
    .expect("digest ledger payload");
    let payload: serde_json::Value = message.try_get("payload").expect("payload");
    assert_eq!(payload["failed_builds"], 15);
    // Distinct workspaces that failed: alpha + beta + three solos.
    assert_eq!(payload["workspaces_affected"], 5);
    assert_eq!(payload["versions"].as_array().expect("versions").len(), 2);
    // Heaviest version first, exact totals, bounded list, honest truncation.
    assert_eq!(payload["versions"][0]["version_name"], "v1");
    assert_eq!(payload["versions"][0]["failed_builds"], 12);
    assert_eq!(payload["versions"][0]["failures"].as_array().expect("list").len(), 10);
    assert_eq!(payload["versions"][0]["truncated"], true);
    assert_eq!(payload["versions"][1]["failed_builds"], 3);
    assert_eq!(payload["versions"][1]["failures"].as_array().expect("list").len(), 3);
    assert_eq!(payload["versions"][1]["truncated"], false);

    let own = rows
        .iter()
        .find(|row| row.3.contains(&template.template_id))
        .expect("template digest");
    let listed = own.1.as_str();
    let _ = listed; // title identity is covered elsewhere; content asserts below
    let listed_count = own.2.matches("build #").count();
    assert_eq!(listed_count, 13); // 10 + omission note carries no build marker; 3 remain
    assert!(own.2.contains("2 more failure(s) for this version omitted"));

    // The other template's digest is its own row, scoped to its org.
    let foreign = rows
        .iter()
        .find(|row| row.3.contains(&other.template_id))
        .expect("other template digest");
    assert_eq!(foreign.3, vec![other.template_id, other_org]);
    assert_eq!(foreign.0, other_creator);
}

// ---------------------------------------------------------------------------
// Organization-correct recipients through template-update authorization
// ---------------------------------------------------------------------------

#[tokio::test]
async fn recipients_are_the_org_principals_the_engine_grants_template_update() {
    let Some((_pg, _fresh, pool)) = fresh_pool("digest-recipients").await else {
        return;
    };
    let org = seed_org(&pool).await;
    let creator = seed_user(&pool, "creator", "active", false, Some(org)).await;
    let template = seed_template(&pool, org, creator, "gpu", 1).await;
    let workspace = seed_workspace(&pool, org, template.template_id, creator, "research").await;
    let now = now_micros();
    seed_failed_build(&pool, org, workspace, template.version_ids[0], 1, creator, "start", "initiator", now - day()).await;

    // In-org updaters are recipients through the existing engine seam...
    let maintainer = seed_user(&pool, "maintainer", "active", false, Some(org)).await;
    grant_template_action(&pool, maintainer, Some(org), "org", "update", "maintainer").await;
    // ...read-only members are not.
    let viewer = seed_user(&pool, "viewer", "active", false, Some(org)).await;
    grant_template_action(&pool, viewer, Some(org), "org", "read", "viewer").await;
    // A foreign-org updater never crosses tenants: the org grant only fires
    // for resources inside ITS organization.
    let foreign_org = seed_org(&pool).await;
    let foreign = seed_user(&pool, "foreign", "active", false, Some(foreign_org)).await;
    grant_template_action(&pool, foreign, Some(foreign_org), "org", "update", "maintainer").await;
    // Plain members without the update permission are not.
    let member = seed_user(&pool, "plain", "active", false, Some(org)).await;
    // Deployment site owners pass everywhere (the same owner path the
    // request pipeline resolves).
    let site_owner = seed_user(&pool, "boss", "active", false, Some(org)).await;
    grant_template_action(&pool, site_owner, None, "site", "*", "owner").await;
    // System and non-active principals are excluded regardless of grants
    // (role names stay distinct: `roles_scope_name_active` is unique per
    // scope; only the site owner role must keep the literal `owner` name).
    let system_user = seed_user(&pool, "svc", "active", true, Some(org)).await;
    grant_template_action(&pool, system_user, Some(org), "org", "update", "maintainer-svc").await;
    let dormant = seed_user(&pool, "dormant", "dormant", false, Some(org)).await;
    grant_template_action(&pool, dormant, Some(org), "org", "update", "maintainer-idle").await;

    report::generate_due(&pool, Uuid::now_v7(), 1, now)
        .await
        .expect("generate");
    let recipients: Vec<Uuid> = digest_rows(&pool).await.into_iter().map(|row| row.0).collect();
    assert!(recipients.contains(&creator), "creator-owner floor must receive");
    assert!(recipients.contains(&maintainer), "org template updater must receive");
    assert!(recipients.contains(&site_owner), "deployment owner must receive");
    assert!(!recipients.contains(&viewer), "read-only member must not receive");
    assert!(!recipients.contains(&foreign), "foreign-org updater must not receive");
    assert!(!recipients.contains(&member), "plain member must not receive");
    assert!(!recipients.contains(&system_user), "system users never receive digests");
    assert!(!recipients.contains(&dormant), "non-active users never receive digests");
}

#[tokio::test]
async fn an_acl_shared_updater_in_the_org_receives_and_outsiders_do_not() {
    let Some((_pg, _fresh, pool)) = fresh_pool("digest-acl").await else {
        return;
    };
    let org = seed_org(&pool).await;
    let creator = seed_user(&pool, "creator", "active", false, Some(org)).await;
    let template_id = Uuid::now_v7();
    let shared = seed_user(&pool, "shared", "active", false, Some(org)).await;
    let outsider = seed_user(&pool, "outsider", "active", false, Some(org)).await;
    let _ = outsider;
    // ACL-share `shared` update on this one template (the OrgMember ACL
    // layer of the same engine), no role grants anywhere.
    sqlx::query(
        "INSERT INTO templates
             (id, organization_id, name, provisioner, active_version_id, created_by, user_acl)
         VALUES ($1, $2, 'shared-tpl', 'terraform', NULL, $3, $4)",
    )
    .bind(template_id)
    .bind(org)
    .bind(creator)
    .bind(serde_json::json!({ shared.to_string(): ["update"] }))
    .execute(&pool)
    .await
    .expect("seed acl template");
    let workspace = seed_workspace(&pool, org, template_id, creator, "research").await;
    let now = now_micros();
    // Needs a version for attribution: reuse a version-less build by first
    // seeding a version row.
    let import_job = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO provisioner_jobs
             (id, organization_id, initiator_id, job_type, provisioner, input, completed_at)
         VALUES ($1, $2, $2, 'template_version_import', 'terraform', '{}'::jsonb, now())",
    )
    .bind(import_job)
    .bind(org)
    .execute(&pool)
    .await
    .expect("seed import job");
    let version = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO template_versions
             (id, template_id, organization_id, name, created_by, import_job_id, source_file_id)
         VALUES ($1, $2, $3, 'v1', $4, $5, $6)",
    )
    .bind(version)
    .bind(template_id)
    .bind(org)
    .bind(creator)
    .bind(import_job)
    .bind(Uuid::now_v7())
    .execute(&pool)
    .await
    .expect("seed version");
    seed_failed_build(&pool, org, workspace, version, 1, creator, "start", "initiator", now - day()).await;

    report::generate_due(&pool, Uuid::now_v7(), 1, now)
        .await
        .expect("generate");
    let recipients: Vec<Uuid> = digest_rows(&pool).await.into_iter().map(|row| row.0).collect();
    assert!(recipients.contains(&creator));
    assert!(recipients.contains(&shared), "ACL update share rides the same gate");
    assert!(!recipients.contains(&outsider));
}

// ---------------------------------------------------------------------------
// Preference + pause gates
// ---------------------------------------------------------------------------

#[tokio::test]
async fn opted_out_and_paused_recipients_are_skipped_never_queued_to_stale() {
    let Some((_pg, _fresh, pool)) = fresh_pool("digest-gates").await else {
        return;
    };
    let org = seed_org(&pool).await;
    let opted_out = seed_user(&pool, "quiet", "active", false, Some(org)).await;
    let watcher = seed_user(&pool, "watcher", "active", false, Some(org)).await;
    // Share update with BOTH users so the RBAC gate admits both; then
    // opt one out through the generic preference row on the 0057 template.
    let template_id = Uuid::now_v7();
    let import_job = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO provisioner_jobs
             (id, organization_id, initiator_id, job_type, provisioner, input, completed_at)
         VALUES ($1, $2, $2, 'template_version_import', 'terraform', '{}'::jsonb, now())",
    )
    .bind(import_job)
    .bind(org)
    .execute(&pool)
    .await
    .expect("seed import job");
    let version = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO template_versions
             (id, template_id, organization_id, name, created_by, import_job_id, source_file_id)
         VALUES ($1, $2, $3, 'v1', $4, $5, $6)",
    )
    .bind(version)
    .bind(template_id)
    .bind(org)
    .bind(opted_out)
    .bind(import_job)
    .bind(Uuid::now_v7())
    .execute(&pool)
    .await
    .expect("seed version");
    sqlx::query(
        "INSERT INTO templates
             (id, organization_id, name, provisioner, active_version_id, created_by, user_acl)
         VALUES ($1, $2, 'gated', 'terraform', $3, $4, $5)",
    )
    .bind(template_id)
    .bind(org)
    .bind(version)
    .bind(opted_out)
    .bind(serde_json::json!({
        opted_out.to_string(): ["update"],
        watcher.to_string(): ["update"],
    }))
    .execute(&pool)
    .await
    .expect("seed template");
    let digest_template_id =
        Uuid::parse_str(DIGEST_TEMPLATE_ID).expect("digest template id");
    sqlx::query(
        "INSERT INTO notification_preferences
             (user_id, template_id, method, level, disabled, created_at, updated_at)
         VALUES ($1, $2, 'any', 'all', true, now(), now())",
    )
    .bind(opted_out)
    .bind(digest_template_id)
    .execute(&pool)
    .await
    .expect("seed preference");

    let workspace = seed_workspace(&pool, org, template_id, opted_out, "research").await;
    let now = now_micros();
    seed_failed_build(&pool, org, workspace, version, 1, opted_out, "start", "initiator", now - day()).await;

    let outcome = report::generate_due(&pool, Uuid::now_v7(), 1, now)
        .await
        .expect("generate");
    let recipients: Vec<Uuid> = digest_rows(&pool).await.into_iter().map(|row| row.0).collect();
    assert_eq!(recipients, vec![watcher], "the opted-out recipient is skipped");
    assert_eq!(outcome.recipients_delivered, 1);
    // The window is still consumed: a skipped time-bound digest is never
    // replayed after an opt-in flip.
    let (_, window_end, _) = anchor(&pool, template_id)
        .await
        .expect("anchor")
        .expect("anchored");
    assert_eq!(window_end, Some(now));

    // Deployment pause: the next window is also skipped (time-bound), not
    // queued for a post-resume flood.
    libredev_notify::Store::new(pool.clone())
        .set_notifier_paused(true)
        .await
        .expect("pause");
    let second = now + report::WEEKLY_CADENCE + chrono::Duration::seconds(1);
    seed_failed_build(&pool, org, workspace, version, 2, opted_out, "start", "initiator", now + day()).await;
    let outcome = report::generate_due(&pool, Uuid::now_v7(), 2, second)
        .await
        .expect("paused generate");
    assert_eq!(outcome.recipients_delivered, 0);
    assert_eq!(digest_rows(&pool).await.len(), 1);
    libredev_notify::Store::new(pool.clone())
        .set_notifier_paused(false)
        .await
        .expect("resume");
    // Resuming does NOT deliver the paused window (anchor moved past it).
    let after_resume = report::generate_due(&pool, Uuid::now_v7(), 3, second)
        .await
        .expect("post-resume replay");
    assert_eq!(after_resume.digests_generated, 0);
    assert_eq!(digest_rows(&pool).await.len(), 1);
}

// ---------------------------------------------------------------------------
// Leader-restart idempotence across the durable state
// ---------------------------------------------------------------------------

#[tokio::test]
async fn a_leader_restart_cannot_duplicate_a_committed_digest() {
    let Some((_pg, _fresh, pool)) = fresh_pool("digest-restart").await else {
        return;
    };
    let org = seed_org(&pool).await;
    let creator = seed_user(&pool, "ada", "active", false, Some(org)).await;
    let template = seed_template(&pool, org, creator, "gpu", 1).await;
    let workspace = seed_workspace(&pool, org, template.template_id, creator, "research").await;
    let first = now_micros();
    seed_failed_build(&pool, org, workspace, template.version_ids[0], 1, creator, "start", "initiator", first - day()).await;
    report::generate_due(&pool, Uuid::now_v7(), 1, first)
        .await
        .expect("first digest");

    // A brand-new term on a restarted replica, days later, with no new
    // failures: cadence says not-due, and even once due the re-checked
    // window is empty. Never a second row.
    for offset_days in [0, 3, 6, 7, 14] {
        let now = first + day() * offset_days;
        let outcome = report::generate_due(&pool, Uuid::now_v7(), 9, now)
            .await
            .expect("restart replay");
        assert_eq!(
            outcome.digests_generated, 0,
            "no digest may re-emit at day offset {offset_days}"
        );
    }
    assert_eq!(digest_rows(&pool).await.len(), 1);
    let (window_end, _, _) = anchor(&pool, template.template_id)
        .await
        .expect("anchor")
        .expect("anchored");
    assert_eq!(window_end, Some(first));
}

// ---------------------------------------------------------------------------
// Migration 0057: down mirror + reapply
// ---------------------------------------------------------------------------

#[tokio::test]
async fn migration_0057_down_mirror_rolls_back_and_reapplies() {
    let Some((_pg, _fresh, pool)) = fresh_pool("digest-migration").await else {
        return;
    };
    // The chain applied the forward file; verify both durable pieces exist.
    let seeded: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM notification_templates
                         WHERE name = 'weekly-failed-build-digest'
                           AND id = $1 AND group_name = 'Workspace Events')",
    )
    .bind(DIGEST_TEMPLATE_ID)
    .fetch_one(&pool)
    .await
    .expect("template probe");
    assert!(seeded, "0057 must seed the digest template row");

    // Manual Down mirror, exactly as documented in the migration header.
    sqlx::raw_sql(
        "DELETE FROM notification_templates WHERE name = 'weekly-failed-build-digest';
         DROP INDEX IF EXISTS weekly_failed_build_digest_state_due;
         DROP TABLE IF EXISTS weekly_failed_build_digest_state;
         DELETE FROM schema_migrations WHERE version = '0057_weekly_failed_build_digest';",
    )
    .execute(&pool)
    .await
    .expect("down mirror");
    let state_gone: bool = sqlx::query_scalar(
        "SELECT to_regclass('weekly_failed_build_digest_state') IS NULL",
    )
    .fetch_one(&pool)
    .await
    .expect("probe");
    assert!(state_gone);
    let template_gone: bool = sqlx::query_scalar(
        "SELECT NOT EXISTS (SELECT 1 FROM notification_templates
                             WHERE name = 'weekly-failed-build-digest')",
    )
    .fetch_one(&pool)
    .await
    .expect("probe");
    assert!(template_gone);

    // Reapplying the exact forward SQL restores both pieces idempotently
    // (the file is forward-only in the runner; tests revert manually).
    sqlx::raw_sql(include_str!(
        "../../libredev-db/migrations/0057_weekly_failed_build_digest.sql"
    ))
    .execute(&pool)
    .await
    .expect("reapply 0057");
    sqlx::raw_sql(include_str!(
        "../../libredev-db/migrations/0057_weekly_failed_build_digest.sql"
    ))
    .execute(&pool)
    .await
    .expect("reapply 0057 is idempotent");
    let restored: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM notification_templates
                         WHERE name = 'weekly-failed-build-digest' AND id = $1)",
    )
    .bind(DIGEST_TEMPLATE_ID)
    .fetch_one(&pool)
    .await
    .expect("restore probe");
    assert!(restored);
    let table_back: bool =
        sqlx::query_scalar("SELECT to_regclass('weekly_failed_build_digest_state') IS NOT NULL")
            .fetch_one(&pool)
            .await
            .expect("restore probe");
    assert!(table_back);
}
