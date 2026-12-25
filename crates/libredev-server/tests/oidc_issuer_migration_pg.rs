//! Acceptance tests for the OIDC issuer-migration workflow
//! (`oidc::issuer_migration`). These drive [`MigrationStore`] directly
//! against real Postgres — the same SQL path the operator CLI runs — and
//! assert on the moved rows, the cleared provider-token columns, the
//! durable audit rows, and the all-or-nothing rollback behaviour. Like the
//! other `*_pg` suites these skip without a Postgres dependency; keep the
//! `TestPg`/`FreshDb` handles alive for as long as the pool is used.

use std::sync::Arc;

use chrono::{Duration, Utc};
use sqlx::{PgPool, Row};
use uuid::Uuid;

use libredev_db::{FreshDb, MigrateDirection, TestPg, bundled_migrations, migrate};
use libredev_server::{
    audit::{AuditRecorder, SqlAuditStore},
    oidc::issuer_migration::{
        IssuerUrlPolicy, MigrationActor, MigrationError, MigrationStore, PgIssuerMigrationStore,
        RecoveryRequest, RelinkPlan, SubjectContinuity, plan_recovery,
    },
};

const SOURCE: &str = "https://old-idp.example.com/realms/main";
const TARGET: &str = "https://id.example.com/realms/main";

// ---------------------------------------------------------------------------
// Harness
// ---------------------------------------------------------------------------

async fn test_pg(tag: &str) -> Option<(TestPg, FreshDb, PgPool)> {
    let pg = match TestPg::start_or_skip().await {
        Ok(Some(pg)) => pg,
        Ok(None) => return None,
        Err(error) => panic!("[{tag}] postgres dependency failed: {error}"),
    };
    let db = pg.fresh_db(tag).await.expect("create fresh database");
    let pool = db.single_pool().expect("create single-connection pool");
    let migrations = bundled_migrations().expect("load migrations");
    migrate(&pool, &migrations, MigrateDirection::Up)
        .await
        .expect("apply migrations");
    Some((pg, db, pool))
}

fn store(pool: &PgPool) -> PgIssuerMigrationStore {
    let audit = Arc::new(
        AuditRecorder::new(Arc::new(SqlAuditStore::new(pool.clone()))).without_exporters(),
    );
    PgIssuerMigrationStore::new(pool.clone(), audit)
}

async fn seed_user(pool: &PgPool, username: &str, has_password: bool) -> Uuid {
    let id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO users (id, username, email, status, login_type, hashed_password) \
         VALUES ($1, $2, $3, 'active', 'password', $4)",
    )
    .bind(id)
    .bind(username)
    .bind(format!("{username}@example.com"))
    .bind(has_password.then(|| "$argon2id$fake-hash".to_owned()))
    .execute(pool)
    .await
    .expect("seed user");
    id
}

/// A user holding the site-scope `owner` role: the role row is site-scoped
/// (`organization_id IS NULL`) and the assignment rides the site sentinel
/// (all-zero uuid), matching the durable owner predicate.
async fn seed_owner(pool: &PgPool, username: &str) -> MigrationActor {
    let user_id = seed_user(pool, username, true).await;
    let role_id = Uuid::now_v7();
    sqlx::query("INSERT INTO roles (id, organization_id, name, is_system) VALUES ($1, NULL, 'owner', true)")
        .bind(role_id)
        .execute(pool)
        .await
        .expect("seed owner role");
    sqlx::query(
        "INSERT INTO role_assignments (role_id, user_id, organization_id) VALUES ($1, $2, $3)",
    )
    .bind(role_id)
    .bind(user_id)
    .bind(Uuid::nil())
    .execute(pool)
    .await
    .expect("assign owner");
    MigrationActor {
        user_id,
        username: username.to_owned(),
    }
}

async fn seed_identity(
    pool: &PgPool,
    user_id: Uuid,
    issuer: &str,
    external_id: &str,
    with_tokens: bool,
) -> Uuid {
    let id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO user_identities \
         (id, user_id, method, issuer, external_id, oauth_access_token, oauth_refresh_token, \
          oauth_expiry) \
         VALUES ($1, $2, 'oidc', $3, $4, $5, $6, $7)",
    )
    .bind(id)
    .bind(user_id)
    .bind(issuer)
    .bind(external_id)
    .bind(if with_tokens { "ldv1.1.cGF5bG9hZA==" } else { "" })
    .bind(if with_tokens { "ldv1.1.cmVmcmVzaA==" } else { "" })
    .bind(with_tokens.then(|| Utc::now() + Duration::days(30)))
    .execute(pool)
    .await
    .expect("seed identity");
    id
}

/// Seed a live session row; the migration must leave it untouched.
async fn seed_session(pool: &PgPool, user_id: Uuid) -> String {
    let token_id = format!("sess{}", user_id.simple());
    sqlx::query(
        "INSERT INTO api_keys (token_id, kind, user_id, hashed_secret, name, expires_at) \
         VALUES ($1, 'session', $2, $3, 'test session', $4)",
    )
    .bind(&token_id)
    .bind(user_id)
    .bind(vec![7u8; 32])
    .bind(Utc::now() + Duration::hours(12))
    .execute(pool)
    .await
    .expect("seed session");
    token_id
}

async fn confirmed_plan(pool: &PgPool, actor: MigrationActor) -> RelinkPlan {
    let store = store(pool);
    let snapshot = store
        .list_identity_links()
        .await
        .expect("snapshot from real schema");
    let request = RecoveryRequest {
        actor,
        previous_issuer: SOURCE.to_owned(),
        target_issuer: TARGET.to_owned(),
        confirm_issuer: Some(TARGET.to_owned()),
        configured_issuer: Some(TARGET.to_owned()),
        continuity: SubjectContinuity::SameSigningKeys,
        policy: IssuerUrlPolicy::default(),
    };
    plan_recovery(&snapshot, &request).expect("plan against real schema")
}

async fn audit_rows(pool: &PgPool, where_clause: &str) -> i64 {
    sqlx::query_scalar::<_, i64>(&format!(
        "SELECT count(*) FROM audit_logs WHERE {where_clause}"
    ))
    .fetch_one(pool)
    .await
    .expect("count audit rows")
}

async fn identity_row(pool: &PgPool, identity_id: Uuid) -> sqlx::postgres::PgRow {
    sqlx::query(
        "SELECT issuer, external_id, oauth_access_token, oauth_refresh_token, oauth_expiry, \
         user_id FROM user_identities WHERE id = $1",
    )
    .bind(identity_id)
    .fetch_one(pool)
    .await
    .expect("read identity row")
}

// ---------------------------------------------------------------------------
// Happy path: rows move, tokens clear, audit commits, sessions survive
// ---------------------------------------------------------------------------

#[tokio::test]
async fn pg_apply_moves_rows_clears_tokens_audits_and_keeps_sessions() {
    let Some((_pg, _db, pool)) = test_pg("issuer-mig-apply").await else {
        return;
    };
    let actor = seed_owner(&pool, "operator").await;
    let alice = seed_user(&pool, "alice", true).await;
    let bob = seed_user(&pool, "bob", false).await;
    let alice_row = seed_identity(&pool, alice, SOURCE, "sub-alice", true).await;
    // Bob's stale row is stored with a trailing slash: it must group with
    // the source issuer and land on the canonical target spelling.
    let bob_row = seed_identity(
        &pool,
        bob,
        &format!("{SOURCE}/"),
        "sub-bob",
        false,
    )
    .await;
    let session = seed_session(&pool, bob).await;

    let plan = confirmed_plan(&pool, actor).await;
    assert_eq!(plan.rows.len(), 2);
    assert!(plan.rows.iter().all(|row| row.stored_issuer.contains(SOURCE)));

    let outcome = store(&pool).apply_relink(&plan).await.expect("apply");
    assert_eq!(outcome.migrated_identities, 2);
    assert_eq!(outcome.provider_token_rows_cleared, 2);
    assert_eq!(outcome.sessions_revoked, 0);

    let alice = identity_row(&pool, alice_row).await;
    let bob = identity_row(&pool, bob_row).await;
    for row in [&alice, &bob] {
        let issuer: String = row.get("issuer");
        assert_eq!(issuer, TARGET);
        let access: String = row.get("oauth_access_token");
        let refresh: String = row.get("oauth_refresh_token");
        assert_eq!(access, "");
        assert_eq!(refresh, "");
        assert!(row.get::<Option<chrono::DateTime<Utc>>, _>("oauth_expiry").is_none());
    }
    let alice_subject: String = alice.get("external_id");
    assert_eq!(alice_subject, "sub-alice", "subjects must not change");

    // The session survives, unrevoked.
    let session_state = sqlx::query(
        "SELECT revoked_at IS NULL AS alive FROM api_keys WHERE token_id = $1",
    )
    .bind(&session)
    .fetch_one(&pool)
    .await
    .expect("session row");
    assert!(session_state.get::<bool, _>("alive"));

    // Durable audit: one batch summary plus one per-user write, committed
    // with the mutation.
    assert_eq!(
        audit_rows(&pool, "resource_type = 'oidc_issuer_migration'").await,
        1
    );
    assert_eq!(
        audit_rows(&pool, "resource_type = 'user' AND diff ? 'oidc_issuer'").await,
        2
    );
    let summary = sqlx::query(
        "SELECT additional_values FROM audit_logs WHERE resource_type = 'oidc_issuer_migration'",
    )
    .fetch_one(&pool)
    .await
    .expect("summary audit");
    let additional: serde_json::Value = summary.get("additional_values");
    assert_eq!(
        additional["oidc_issuer_migration"]["target_issuer"].as_str(),
        Some(TARGET)
    );
    assert_eq!(additional["summary"]["migrated_identities"].as_i64(), Some(2));
    assert_eq!(additional["summary"]["sessions_revoked"].as_i64(), Some(0));
    let rendered = additional.to_string();
    for forbidden in ["ldv1.", "oauth_access_token", "hunter2"] {
        assert!(!rendered.contains(forbidden), "audit leaked {forbidden}");
    }
}

// ---------------------------------------------------------------------------
// Refusals: nothing writes, nothing audits
// ---------------------------------------------------------------------------

#[tokio::test]
async fn pg_apply_refuses_non_owner_actor_and_writes_nothing() {
    let Some((_pg, _db, pool)) = test_pg("issuer-mig-notowner").await else {
        return;
    };
    let stranger = MigrationActor {
        user_id: seed_user(&pool, "stranger", true).await,
        username: "stranger".to_owned(),
    };
    let alice = seed_user(&pool, "alice", true).await;
    let row = seed_identity(&pool, alice, SOURCE, "sub-alice", false).await;

    let plan = confirmed_plan(&pool, stranger).await;
    let error = store(&pool)
        .apply_relink(&plan)
        .await
        .expect_err("non-owners cannot migrate identities");
    assert!(matches!(error, MigrationError::NotAuthorized), "{error}");
    let stored: String = identity_row(&pool, row).await.get("issuer");
    assert_eq!(stored, SOURCE);
    assert_eq!(audit_rows(&pool, "resource_type = 'oidc_issuer_migration'").await, 0);
}

#[tokio::test]
async fn pg_apply_aborts_the_whole_plan_on_post_plan_collision() {
    let Some((_pg, _db, pool)) = test_pg("issuer-mig-collision").await else {
        return;
    };
    let actor = seed_owner(&pool, "operator").await;
    let alice = seed_user(&pool, "alice", true).await;
    let clean = seed_user(&pool, "clean", true).await;
    let alice_row = seed_identity(&pool, alice, SOURCE, "sub-clash", true).await;
    let clean_row = seed_identity(&pool, clean, SOURCE, "sub-clean", true).await;

    let plan = confirmed_plan(&pool, actor).await;
    assert_eq!(plan.rows.len(), 2);
    // The world moves after planning: carol links the clashing subject
    // under the target (stored with a variant spelling).
    let carol = seed_user(&pool, "carol", true).await;
    seed_identity(&pool, carol, &format!("{TARGET}/"), "sub-clash", false).await;

    let error = store(&pool)
        .apply_relink(&plan)
        .await
        .expect_err("identity merging is never automatic");
    assert!(matches!(error, MigrationError::SubjectCollision), "{error}");
    // All-or-nothing: even the clean row is untouched and no audit exists.
    assert_eq!(
        identity_row(&pool, alice_row).await.get::<String, _>("issuer"),
        SOURCE
    );
    assert_eq!(
        identity_row(&pool, clean_row).await.get::<String, _>("issuer"),
        SOURCE
    );
    assert_eq!(
        identity_row(&pool, clean_row)
            .await
            .get::<String, _>("oauth_access_token"),
        "ldv1.1.cGF5bG9hZA=="
    );
    assert_eq!(audit_rows(&pool, "resource_type = 'oidc_issuer_migration'").await, 0);
    assert_eq!(audit_rows(&pool, "resource_type = 'user'").await, 0);
}

#[tokio::test]
async fn pg_apply_detects_row_drift_and_rolls_back() {
    let Some((_pg, _db, pool)) = test_pg("issuer-mig-drift").await else {
        return;
    };
    let actor = seed_owner(&pool, "operator").await;
    let alice = seed_user(&pool, "alice", true).await;
    let clean = seed_user(&pool, "clean", true).await;
    let alice_row = seed_identity(&pool, alice, SOURCE, "sub-alice", false).await;
    let clean_row = seed_identity(&pool, clean, SOURCE, "sub-clean", false).await;

    let plan = confirmed_plan(&pool, actor).await;
    // Someone re-keyed alice's row to a third issuer after the analysis.
    sqlx::query("UPDATE user_identities SET issuer = 'https://third.example.com' WHERE id = $1")
        .bind(alice_row)
        .execute(&pool)
        .await
        .expect("drift alice row");

    let error = store(&pool)
        .apply_relink(&plan)
        .await
        .expect_err("a stale plan must refuse");
    assert!(matches!(error, MigrationError::StalePlan), "{error}");
    assert_eq!(
        identity_row(&pool, alice_row).await.get::<String, _>("issuer"),
        "https://third.example.com"
    );
    // The transaction rolled back: the clean row never moved either.
    assert_eq!(
        identity_row(&pool, clean_row).await.get::<String, _>("issuer"),
        SOURCE
    );
    assert_eq!(audit_rows(&pool, "resource_type = 'user'").await, 0);
}

// ---------------------------------------------------------------------------
// Projection honesty over the real schema
// ---------------------------------------------------------------------------

#[tokio::test]
async fn pg_snapshot_reports_edges_and_excludes_dead_users() {
    let Some((_pg, _db, pool)) = test_pg("issuer-mig-snapshot").await else {
        return;
    };
    let alice = seed_user(&pool, "alice", true).await;
    seed_identity(&pool, alice, SOURCE, "sub-alice", true).await;
    // Edge row: no provider subject, and an account without a password.
    let ghost = seed_user(&pool, "ghost", false).await;
    seed_identity(&pool, ghost, SOURCE, "", false).await;
    // Soft-deleted user: excluded from links, counted as orphan.
    let dead = seed_user(&pool, "dead", true).await;
    seed_identity(&pool, dead, SOURCE, "sub-dead", false).await;
    sqlx::query("UPDATE users SET deleted_at = now() WHERE id = $1")
        .bind(dead)
        .execute(&pool)
        .await
        .expect("soft-delete user");

    let snapshot = store(&pool)
        .list_identity_links()
        .await
        .expect("snapshot");
    assert_eq!(snapshot.orphan_identity_rows, 1);
    assert_eq!(snapshot.links.len(), 2);
    assert!(snapshot.links.iter().all(|link| link.username != "dead"));
    let ghost = snapshot
        .links
        .iter()
        .find(|link| link.username == "ghost")
        .expect("ghost row reported");
    assert!(ghost.external_id.is_empty());
    assert!(
        !ghost.can_verify_conversion,
        "a passwordless account must be reported as needing an owner"
    );
}
