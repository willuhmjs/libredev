//! Real-Postgres coverage for the identity-lifecycle lane: the inactive-
//! account dormancy sweeper (`scheduler::dormancy`) and the expired-API-key
//! purge (`audit::retention::ExpiredKeyPurger` +
//! `PgAuthStore::purge_expired_keys_tx`).
//!
//! Pinned contracts (see the module docs for the full statement):
//! candidacy is human-only and status-conditional; the cutoff is strict and
//! falls back to `created_at`; every transition carries its status-trail and
//! audit rows atomically (rollback leaves nothing); the sweep never touches
//! credentials; sign-in reactivation revives and refreshes in one write; the
//! HA election makes each pass a singleton; and expired keys only die after
//! the grace window, revoked rows never.

use std::time::Duration as StdDuration;

use chrono::{DateTime, Duration, DurationRound, Utc};
use libredev_config::{ActivityConfig, RetentionConfig};
use libredev_db::coord::{self, LockSection};
use libredev_db::{FreshDb, MigrateDirection, TestPg, bundled_migrations, migrate};
use libredev_server::audit::retention::{ExpiredKeyPurger, KeyPurgeOutcome};
use libredev_server::audit::{SqlAuditStore, retention::DEFAULT_KEY_PURGE_BATCH_LIMIT};
use libredev_server::authn::AuthStore as _;
use libredev_server::authn::pg_store::PgAuthStore;
use libredev_server::scheduler::dormancy::{DormancyOutcome, DormancySweeper};
use sqlx::PgPool;
use uuid::Uuid;

/// Fixed anchor so seeded ages and sweep clocks agree exactly, truncated to
/// the second (Postgres stores microseconds; chrono ns would round-trip
/// lossily otherwise).
fn base() -> DateTime<Utc> {
    Utc::now()
        .duration_trunc(Duration::seconds(1))
        .expect("in-range clock")
}

struct Fix {
    #[allow(dead_code)]
    pg: TestPg,
    #[allow(dead_code)]
    fresh: FreshDb,
    pool: PgPool,
}

impl Fix {
    async fn start(tag: &str) -> Option<Self> {
        let Some(pg) = TestPg::start_or_skip()
            .await
            .expect("classify test Postgres availability")
        else {
            eprintln!("SKIP {tag}: Postgres is unavailable");
            return None;
        };
        let fresh = pg.fresh_db(tag).await.expect("fresh database");
        let pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(8)
            .connect(&fresh.url)
            .await
            .expect("connect pool");
        let migrations = bundled_migrations().expect("load migrations");
        migrate(&pool, &migrations, MigrateDirection::Up)
            .await
            .expect("migrate");
        Some(Self { pg, fresh, pool })
    }

    /// Seed a human account with an explicit creation and activity time
    /// (`last_seen = None` means created-but-never-seen).
    async fn seed_user(
        &self,
        username: &str,
        status: &str,
        created_at: DateTime<Utc>,
        last_seen: Option<DateTime<Utc>>,
    ) -> Uuid {
        let id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO users (id, username, email, status, created_at, updated_at, last_seen_at) \
             VALUES ($1, $2, $3, $4::user_status, $5, $5, $6)",
        )
        .bind(id)
        .bind(username)
        .bind(format!("{username}@example.com"))
        .bind(status)
        .bind(created_at)
        .bind(last_seen)
        .execute(&self.pool)
        .await
        .expect("seed user");
        id
    }

    async fn seed_machine_user(
        &self,
        username: &str,
        is_service_account: bool,
        created_at: DateTime<Utc>,
    ) -> Uuid {
        let id = Uuid::now_v7();
        if is_service_account {
            sqlx::query(
                "INSERT INTO users (id, username, email, hashed_password, status, login_type, \
                 is_service_account, created_at, updated_at) \
                 VALUES ($1, $2, '', NULL, 'active', 'none', true, $3, $3)",
            )
            .bind(id)
            .bind(username)
            .bind(created_at)
            .execute(&self.pool)
            .await
            .expect("seed service account");
        } else {
            sqlx::query(
                "INSERT INTO users (id, username, email, status, is_system, created_at, updated_at) \
                 VALUES ($1, $2, $3, 'active', true, $4, $4)",
            )
            .bind(id)
            .bind(username)
            .bind(format!("{username}@example.com"))
            .bind(created_at)
            .execute(&self.pool)
            .await
            .expect("seed system user");
        }
        id
    }

    async fn status(&self, user_id: Uuid) -> String {
        sqlx::query_scalar::<_, String>("SELECT status::text FROM users WHERE id = $1")
            .bind(user_id)
            .fetch_one(&self.pool)
            .await
            .expect("read status")
    }

    async fn count(&self, sql: &str) -> i64 {
        sqlx::query_scalar::<_, i64>(sql)
            .fetch_one(&self.pool)
            .await
            .expect("count")
    }
}

fn sweeper(pool: PgPool, inactive_days: i64) -> DormancySweeper {
    DormancySweeper::new(
        pool,
        ActivityConfig {
            inactive_after: StdDuration::from_secs(inactive_days as u64 * 24 * 60 * 60),
            ..ActivityConfig::default()
        },
    )
}

#[tokio::test]
async fn dormancy_sweep_marks_stale_humans_with_trail_and_audit() {
    let Some(fix) = Fix::start("dormancymark").await else {
        return;
    };
    let now = base();
    let stale = fix
        .seed_user(
            "stale",
            "active",
            now - Duration::days(200),
            Some(now - Duration::days(120)),
        )
        .await;
    let never_seen = fix
        .seed_user("ghost", "active", now - Duration::days(120), None)
        .await;
    let fresh = fix
        .seed_user(
            "fresh",
            "active",
            now - Duration::days(200),
            Some(now - Duration::days(2)),
        )
        .await;
    // Exactly on the 90-day cutoff: strict `<` keeps this account active.
    let boundary = fix
        .seed_user(
            "boundary",
            "active",
            now - Duration::days(200),
            Some(now - Duration::days(90)),
        )
        .await;
    // Seed a live credential: the sweep must leave credentials untouched.
    sqlx::query(
        "INSERT INTO api_keys (token_id, kind, user_id, hashed_secret, expires_at) \
         VALUES ('stale-session', 'session', $1, '\\x41', $2)",
    )
    .bind(stale)
    .bind(now + Duration::days(1))
    .execute(&fix.pool)
    .await
    .expect("seed session row");

    let outcome = sweeper(fix.pool.clone(), 90)
        .mark_once_at(now)
        .await
        .expect("sweep runs");
    assert!(matches!(
        outcome,
        DormancyOutcome::Ran(report) if report.marked == 2
    ));
    assert_eq!(fix.status(stale).await, "dormant");
    assert_eq!(fix.status(never_seen).await, "dormant");
    assert_eq!(fix.status(fresh).await, "active");
    assert_eq!(fix.status(boundary).await, "active");

    // One trail row and one `dormancy`-tagged audit record per marked
    // account, and nothing for the untouched ones.
    let trail: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM user_status_changes \
         WHERE user_id = ANY(ARRAY[$1, $2]) AND new_status = 'dormant'",
    )
    .bind(stale)
    .bind(never_seen)
    .fetch_one(&fix.pool)
    .await
    .expect("trail count");
    assert_eq!(trail, 2);
    let audits: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_logs \
         WHERE resource_type = 'user' AND additional_values -> 'additional_fields' ->> 'trigger' = 'dormancy'",
    )
    .fetch_one(&fix.pool)
    .await
    .expect("audit count");
    assert_eq!(audits, 2);

    // Dormancy never revokes: the marked owner's credential row is intact,
    // unrevoked, and still counts against the batch of live sessions.
    let intact: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM api_keys WHERE token_id = 'stale-session' AND revoked_at IS NULL",
    )
    .fetch_one(&fix.pool)
    .await
    .expect("credential intact");
    assert_eq!(intact, 1);

    // A second pass finds nothing left to mark (idempotent sweep).
    let second = sweeper(fix.pool.clone(), 90)
        .mark_once_at(now)
        .await
        .expect("second sweep");
    assert!(matches!(
        second,
        DormancyOutcome::Ran(report) if report.marked == 0
    ));
}

#[tokio::test]
async fn dormancy_sweep_never_touches_machine_suspended_or_deleted() {
    let Some(fix) = Fix::start("dormancyexcl").await else {
        return;
    };
    let now = base();
    let old = || now - Duration::days(200);
    let system = fix.seed_machine_user("sys-bot", false, old()).await;
    let service = fix.seed_machine_user("svc-token", true, old()).await;
    let suspended = fix
        .seed_user("paused", "suspended", old(), Some(old()))
        .await;
    let deleted = fix.seed_user("gone", "active", old(), Some(old())).await;
    sqlx::query("UPDATE users SET deleted_at = now() WHERE id = $1")
        .bind(deleted)
        .execute(&fix.pool)
        .await
        .expect("soft delete");

    let outcome = sweeper(fix.pool.clone(), 90)
        .mark_once_at(now)
        .await
        .expect("sweep runs");
    assert!(matches!(
        outcome,
        DormancyOutcome::Ran(report) if report.marked == 0
    ));
    assert_eq!(fix.status(system).await, "active");
    assert_eq!(fix.status(service).await, "active");
    assert_eq!(fix.status(suspended).await, "suspended");
    assert_eq!(fix.count("SELECT count(*) FROM audit_logs").await, 0);
}

#[tokio::test]
async fn dormancy_transaction_rollback_leaves_no_trace() {
    let Some(fix) = Fix::start("dormancyrb").await else {
        return;
    };
    let now = base();
    let stale = fix
        .seed_user(
            "stale",
            "active",
            now - Duration::days(200),
            Some(now - Duration::days(120)),
        )
        .await;
    let cutoff = now - Duration::days(90);

    // Drive the production statement directly inside a transaction that
    // rolls back: the user, trail row, and audit record must all vanish.
    let mut tx = fix.pool.begin().await.expect("begin");
    let report = libredev_server::scheduler::dormancy::mark_inactive_tx(&mut *tx, cutoff, 50)
        .await
        .expect("mark in tx");
    assert_eq!(report.marked, 1);
    tx.rollback().await.expect("rollback");

    assert_eq!(fix.status(stale).await, "active");
    assert_eq!(
        fix.count("SELECT count(*) FROM user_status_changes").await,
        0
    );
    assert_eq!(fix.count("SELECT count(*) FROM audit_logs").await, 0);

    // And the committed path is durable across the connection boundary.
    let outcome = sweeper(fix.pool.clone(), 90)
        .mark_once_at(now)
        .await
        .expect("sweep commits");
    assert!(matches!(
        outcome,
        DormancyOutcome::Ran(report) if report.marked == 1
    ));
    assert_eq!(fix.status(stale).await, "dormant");
}

#[tokio::test]
async fn dormancy_ha_election_holds_the_sweep_to_one_worker() {
    let Some(fix) = Fix::start("dormancyha").await else {
        return;
    };
    let now = base();
    let stale = fix
        .seed_user(
            "stale",
            "active",
            now - Duration::days(200),
            Some(now - Duration::days(120)),
        )
        .await;

    // A second "replica" holds the section for the whole transaction; the
    // sweeper must report Locked and mark nothing.
    let holder = coord::acquire(&fix.pool, LockSection::UserDormancy)
        .await
        .expect("acquire election")
        .expect("section is free");
    let outcome = sweeper(fix.pool.clone(), 90)
        .mark_once_at(now)
        .await
        .expect("locked pass does not error");
    assert_eq!(outcome, DormancyOutcome::Locked);
    assert_eq!(fix.status(stale).await, "active");
    drop(holder);

    // After release the next pass wins and does the work.
    let outcome = sweeper(fix.pool.clone(), 90)
        .mark_once_at(now)
        .await
        .expect("post-release sweep");
    assert!(matches!(
        outcome,
        DormancyOutcome::Ran(report) if report.marked == 1
    ));
}

#[tokio::test]
async fn sign_in_reactivation_revives_and_refreshes_activity() {
    let Some(fix) = Fix::start("dormancyreact").await else {
        return;
    };
    let now = base();
    let stale = fix
        .seed_user(
            "stale",
            "active",
            now - Duration::days(200),
            Some(now - Duration::days(120)),
        )
        .await;
    let outcome = sweeper(fix.pool.clone(), 90)
        .mark_once_at(now)
        .await
        .expect("sweep runs");
    assert!(matches!(
        outcome,
        DormancyOutcome::Ran(report) if report.marked == 1
    ));
    assert_eq!(fix.status(stale).await, "dormant");

    // Sign-in path: reactivate_user flips the status AND refreshes
    // last_seen_at in one statement, so the very next sweep (same `now`)
    // must not re-demote the account.
    let store = PgAuthStore::new(fix.pool.clone());
    store.reactivate_user(stale).await.expect("reactivate");
    assert_eq!(fix.status(stale).await, "active");
    let outcome = sweeper(fix.pool.clone(), 90)
        .mark_once_at(now)
        .await
        .expect("sweep after reactivation");
    assert!(matches!(
        outcome,
        DormancyOutcome::Ran(report) if report.marked == 0
    ));

    // mark_user_seen is a monotonic high-water mark: an older touch from a
    // lagging replica never rewinds observed activity.
    store
        .mark_user_seen(stale, now - Duration::days(30))
        .await
        .expect("mark seen");
    let stored =
        sqlx::query_scalar::<_, DateTime<Utc>>("SELECT last_seen_at FROM users WHERE id = $1")
            .bind(stale)
            .fetch_one(&fix.pool)
            .await
            .expect("read last_seen");
    assert!(stored >= now);
}

#[tokio::test]
async fn mark_user_seen_fails_closed_for_unknown_principals() {
    let Some(fix) = Fix::start("dormancyseen").await else {
        return;
    };
    let store = PgAuthStore::new(fix.pool.clone());
    store
        .mark_user_seen(Uuid::now_v7(), Utc::now())
        .await
        .expect_err("unknown user must fail closed");
    // Soft-deleted rows are never revived by a late touch either.
    let gone = fix
        .seed_user("gone", "active", Utc::now(), Some(Utc::now()))
        .await;
    sqlx::query("UPDATE users SET deleted_at = now() WHERE id = $1")
        .bind(gone)
        .execute(&fix.pool)
        .await
        .expect("soft delete");
    store
        .mark_user_seen(gone, Utc::now())
        .await
        .expect_err("deleted user must fail closed");
}

async fn seed_key(fix: &Fix, token_id: &str, user_id: Uuid, expires_at: DateTime<Utc>) {
    sqlx::query(
        "INSERT INTO api_keys (token_id, kind, user_id, hashed_secret, expires_at) \
         VALUES ($1, 'pat', $2, '\\x42', $3)",
    )
    .bind(token_id)
    .bind(user_id)
    .bind(expires_at)
    .execute(&fix.pool)
    .await
    .expect("seed key");
}

#[tokio::test]
async fn expired_key_purge_honors_grace_boundary_batches_and_revocations() {
    let Some(fix) = Fix::start("keypurge").await else {
        return;
    };
    let now = base();
    let user = fix.seed_user("owner", "active", now, Some(now)).await;
    // Expired 10 days ago; grace is 1 day, so a sweep at `now` must delete.
    seed_key(&fix, "well-expired", user, now - Duration::days(10)).await;
    // Expired 12 hours ago: inside the grace window, must survive.
    seed_key(&fix, "recent-expiry", user, now - Duration::hours(12)).await;
    // Revoked long ago: never in the purge's scope regardless of expiry.
    seed_key(&fix, "revoked-old", user, now - Duration::days(30)).await;
    sqlx::query("UPDATE api_keys SET revoked_at = now() WHERE token_id = 'revoked-old'")
        .execute(&fix.pool)
        .await
        .expect("revoke");
    // Still live: unexpired keys are never touched.
    seed_key(&fix, "alive", user, now + Duration::days(30)).await;

    let retention = RetentionConfig {
        expired_api_keys_grace: StdDuration::from_secs(24 * 60 * 60),
        ..RetentionConfig::default()
    };
    let purger = ExpiredKeyPurger::new(SqlAuditStore::new(fix.pool.clone()), retention);
    let outcome = purger.purge_once_at(now).await.expect("purge runs");
    assert!(matches!(outcome, KeyPurgeOutcome::Ran(report) if report.deleted == 1));

    let still_there: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM api_keys WHERE token_id = ANY(ARRAY['recent-expiry', 'revoked-old', 'alive'])",
    )
    .fetch_one(&fix.pool)
    .await
    .expect("survivor count");
    assert_eq!(still_there, 3);
    let gone: i64 =
        sqlx::query_scalar("SELECT count(*) FROM api_keys WHERE token_id = 'well-expired'")
            .fetch_one(&fix.pool)
            .await
            .expect("purge count");
    assert_eq!(gone, 0);

    // Batch bound: many expired keys delete at most `batch_limit` per pass.
    for day in 20..30 {
        seed_key(
            &fix,
            &format!("bulk-{day}"),
            user,
            now - Duration::days(day),
        )
        .await;
    }
    let bounded = ExpiredKeyPurger::new(SqlAuditStore::new(fix.pool.clone()), retention)
        .with_batch_limit(3)
        .purge_once_at(now)
        .await
        .expect("bounded purge");
    assert!(matches!(bounded, KeyPurgeOutcome::Ran(report) if report.deleted == 3));
    let remaining: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM api_keys WHERE token_id LIKE 'bulk-%' AND revoked_at IS NULL",
    )
    .fetch_one(&fix.pool)
    .await
    .expect("bulk remaining");
    assert_eq!(remaining, 7);

    // Grace zero is not just disabled at the worker: the store call itself
    // only deletes strictly-past rows, never the exact boundary instant.
    let mut conn = fix.pool.acquire().await.expect("conn");
    let deleted = PgAuthStore::purge_expired_keys_tx(
        &mut *conn,
        now - Duration::hours(12),
        DEFAULT_KEY_PURGE_BATCH_LIMIT,
    )
    .await
    .expect("boundary purge call");
    assert_eq!(deleted, 0, "expires_at == cutoff must never delete");
}

#[tokio::test]
async fn expired_key_purge_respects_election_and_grace_gate() {
    let Some(fix) = Fix::start("keypurgeha").await else {
        return;
    };
    let now = base();
    let user = fix.seed_user("owner", "active", now, Some(now)).await;
    seed_key(&fix, "expired", user, now - Duration::days(3)).await;

    // Zero grace: Disabled, and the key survives untouched.
    let off = ExpiredKeyPurger::new(
        SqlAuditStore::new(fix.pool.clone()),
        RetentionConfig::default(),
    );
    assert!(!off.enabled());
    assert_eq!(
        off.purge_once_at(now).await.expect("no db touch"),
        KeyPurgeOutcome::Disabled
    );

    // Enabled but locked by another replica: Locked, nothing deleted.
    let on = ExpiredKeyPurger::new(
        SqlAuditStore::new(fix.pool.clone()),
        RetentionConfig {
            expired_api_keys_grace: StdDuration::from_secs(60 * 60),
            ..RetentionConfig::default()
        },
    );
    let holder = coord::acquire(&fix.pool, LockSection::ApiKeyPurge)
        .await
        .expect("election acquire")
        .expect("section free");
    assert_eq!(
        on.purge_once_at(now).await.expect("locked pass"),
        KeyPurgeOutcome::Locked
    );
    drop(holder);

    // Released: one pass collects the expired key.
    let outcome = on.purge_once_at(now).await.expect("purge runs");
    assert!(matches!(outcome, KeyPurgeOutcome::Ran(report) if report.deleted == 1));
    // The dormant-logins lane's exclusions stay intact: the user row is
    // untouched by the key purge.
    assert_eq!(fix.status(user).await, "active");
}
