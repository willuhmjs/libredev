//! Durable-store coverage for the GitHub sign-in identity lane
//! (`PgGithubStore` against the real `user_identities` schema).
//!
//! The in-memory store mirrors these rules; this suite proves the SQL
//! against Postgres: the unique index `(method, issuer, external_id)`
//! namespaces issuers and rejects double binds, `oauth_*` columns stay at
//! their empty defaults (this lane seals nothing at rest), the first
//! federated login is seeded as owner through the shared bootstrap path,
//! and username/email collisions discriminate into typed errors. Skips
//! without a Postgres dependency (`LIBREDEV_TEST_PG` or Docker), like the
//! other `*_pg` suites; keep the `TestPg` handle alive as long as the
//! pool is used.

use serde_json::json;
use sqlx::Row;
use uuid::Uuid;

use libredev_db::{MigrateDirection, TestPg, bundled_migrations, migrate};
use libredev_server::{
    authn::store::{Role, StoreError},
    github_auth::store::{GithubIdentityStore, GithubProvisionError, PgGithubStore},
};

const ISSUER: &str = "https://api.github.com";
const GHES_ISSUER: &str = "https://ghe.example.com/api/v3";

async fn migrated_store(pg: &TestPg, tag: &str) -> (libredev_db::FreshDb, sqlx::PgPool) {
    let db = pg.fresh_db(tag).await.expect("create fresh database");
    let pool = db.single_pool().expect("create single-connection pool");
    let migrations = bundled_migrations().expect("load migrations");
    migrate(&pool, &migrations, MigrateDirection::Up)
        .await
        .expect("apply migrations");
    (db, pool)
}

/// Starts Postgres and hands back everything a test must keep alive while
/// the pool is in use (`TestPg` reaps its container on drop).
async fn test_store(
    tag: &str,
) -> Option<(TestPg, libredev_db::FreshDb, PgGithubStore, sqlx::PgPool)> {
    let pg = match TestPg::start_or_skip().await {
        Ok(Some(pg)) => pg,
        Ok(None) => return None,
        Err(error) => panic!("[{tag}] postgres dependency failed: {error}"),
    };
    let (db, pool) = migrated_store(&pg, tag).await;
    Some((pg, db, PgGithubStore::new(pool.clone()), pool))
}

fn claims(login: &str) -> serde_json::Value {
    json!({"login": login, "github_id": 1001})
}

async fn seed_password_user(pool: &sqlx::PgPool, email: &str, username: &str) -> Uuid {
    sqlx::query(
        "INSERT INTO users (username, email, hashed_password, status, login_type) \
         VALUES ($1, $2, $3, 'active', 'password') RETURNING id",
    )
    .bind(username)
    .bind(email)
    .bind(&b"test-password-hash"[..])
    .fetch_one(pool)
    .await
    .expect("seed password user")
    .try_get("id")
    .expect("user id")
}

#[tokio::test]
async fn first_github_login_is_seeded_as_owner() {
    let Some((_pg, _db, store, pool)) = test_store("github-first-owner").await else {
        return;
    };
    let user = store
        .provision_user(
            "ada@example.com",
            "ada",
            Role::Member,
            ISSUER,
            "1001",
            &claims("ada"),
        )
        .await
        .expect("provision first github user");

    // The durable row is identity-only: no password material.
    let hashed: Option<String> =
        sqlx::query_scalar("SELECT hashed_password FROM users WHERE id = $1")
            .bind(user.id)
            .fetch_one(&pool)
            .await
            .expect("read user");
    assert!(hashed.is_none(), "federated accounts carry no password");

    // First-owner bootstrap ran: a site role assignment exists.
    let assignments: i64 =
        sqlx::query_scalar("SELECT count(*)::bigint FROM role_assignments WHERE user_id = $1")
            .bind(user.id)
            .fetch_one(&pool)
            .await
            .expect("count assignments");
    assert_eq!(assignments, 1, "the first login must be seeded as owner");

    // The identity row is complete and token columns stay empty.
    let row = sqlx::query(
        "SELECT method, oauth_access_token, oauth_refresh_token, claims \
         FROM user_identities WHERE method = 'github' AND issuer = $1 AND external_id = $2",
    )
    .bind(ISSUER)
    .bind("1001")
    .fetch_one(&pool)
    .await
    .expect("identity row");
    let method: String = row.get("method");
    let access: String = row.get("oauth_access_token");
    let refresh: String = row.get("oauth_refresh_token");
    assert_eq!(method, "github");
    assert!(access.is_empty() && refresh.is_empty(), "no tokens at rest");
    let stored: serde_json::Value = row.get("claims");
    assert_eq!(stored["login"], json!("ada"));

    // A second login (any method) is a plain Member: the advisory-lock
    // count check saw a non-empty users table.
    let second = store
        .provision_user(
            "bob@example.com",
            "bob",
            Role::Member,
            ISSUER,
            "1002",
            &claims("bob"),
        )
        .await
        .expect("provision second github user");
    assert_eq!(second.role, Role::Member);
    let assignments: i64 =
        sqlx::query_scalar("SELECT count(*)::bigint FROM role_assignments WHERE user_id = $1")
            .bind(second.id)
            .fetch_one(&pool)
            .await
            .expect("count assignments");
    assert_eq!(assignments, 0);
}

#[tokio::test]
async fn issuers_namespace_and_duplicates_are_refused() {
    let Some((_pg, _db, store, _pool)) = test_store("github-issuers").await else {
        return;
    };
    let home = store
        .provision_user(
            "ada@example.com",
            "ada",
            Role::Member,
            ISSUER,
            "1001",
            &claims("ada"),
        )
        .await
        .expect("github.com identity");
    let enterprise = store
        .provision_user(
            "ghes-ada@example.com",
            "ghes-ada",
            Role::Member,
            GHES_ISSUER,
            "1001",
            &claims("ada"),
        )
        .await
        .expect("ghes identity reuses the numeric id");
    assert_ne!(home.id, enterprise.id);

    let found_home = store
        .find_identity(ISSUER, "1001")
        .await
        .expect("lookup")
        .expect("github.com binding");
    let found_enterprise = store
        .find_identity(GHES_ISSUER, "1001")
        .await
        .expect("lookup")
        .expect("ghes binding");
    assert_eq!(found_home.user_id, home.id);
    assert_eq!(found_enterprise.user_id, enterprise.id);
    assert!(
        store
            .find_identity(ISSUER, "9999")
            .await
            .expect("lookup")
            .is_none()
    );

    // The unique index rejects a second bind of the same triple.
    let duplicate = store
        .provision_user(
            "other@example.com",
            "other",
            Role::Member,
            ISSUER,
            "1001",
            &claims("other"),
        )
        .await;
    assert!(
        matches!(
            duplicate,
            Err(GithubProvisionError::Failed(StoreError::Conflict(_)))
        ),
        "duplicate identity must be refused, got {duplicate:?}"
    );
}

#[tokio::test]
async fn collisions_discriminate_between_username_and_email() {
    let Some((_pg, _db, store, _pool)) = test_store("github-collisions").await else {
        return;
    };
    store
        .provision_user(
            "ada@example.com",
            "Ada",
            Role::Member,
            ISSUER,
            "1001",
            &claims("ada"),
        )
        .await
        .expect("provision");

    // Username collisions are case-insensitive (lower(username) index).
    let clash = store
        .provision_user(
            "fresh@example.com",
            "ada",
            Role::Member,
            ISSUER,
            "1002",
            &claims("clash"),
        )
        .await;
    assert!(
        matches!(clash, Err(GithubProvisionError::UsernameTaken)),
        "got {clash:?}"
    );

    let clash = store
        .provision_user(
            "ADA@example.com",
            "someone",
            Role::Member,
            ISSUER,
            "1003",
            &claims("mail"),
        )
        .await;
    assert!(
        matches!(clash, Err(GithubProvisionError::EmailTaken)),
        "got {clash:?}"
    );
}

#[tokio::test]
async fn refresh_profile_rewrites_the_claim_snapshot() {
    let Some((_pg, _db, store, pool)) = test_store("github-refresh").await else {
        return;
    };
    store
        .provision_user(
            "ada@example.com",
            "ada",
            Role::Member,
            ISSUER,
            "1001",
            &claims("ada"),
        )
        .await
        .expect("provision");
    store
        .refresh_profile(ISSUER, "1001", &json!({"login": "ada-renamed"}))
        .await
        .expect("refresh");
    let stored: serde_json::Value = sqlx::query_scalar(
        "SELECT claims FROM user_identities WHERE method = 'github' AND issuer = $1 AND external_id = $2",
    )
    .bind(ISSUER)
    .bind("1001")
    .fetch_one(&pool)
    .await
    .expect("claims");
    assert_eq!(stored["login"], json!("ada-renamed"));
    // Refresh of an unknown identity is a silent no-op.
    store
        .refresh_profile(ISSUER, "404", &json!({}))
        .await
        .expect("no-op refresh");
}

#[tokio::test]
async fn conversion_bind_rechecks_email_and_namespaces_methods() {
    let Some((_pg, _db, store, pool)) = test_store("github-conversion-bind").await else {
        return;
    };
    let alice = seed_password_user(&pool, "ada@example.com", "ada").await;
    let bob = seed_password_user(&pool, "bob@example.com", "bob").await;
    // The same issuer and numeric subject may exist under another method;
    // conversion uniqueness is (method, issuer, external_id), not email or a
    // cross-provider global subject namespace.
    sqlx::query(
        "INSERT INTO user_identities (user_id, method, issuer, external_id) \
         VALUES ($1, 'oidc', $2, '1001')",
    )
    .bind(bob)
    .bind(ISSUER)
    .execute(&pool)
    .await
    .expect("other-method identity");
    store
        .bind_identity(alice, "ada@example.com", ISSUER, "1001", &claims("ada"))
        .await
        .expect("bind github identity");
    let row = sqlx::query(
        "SELECT user_id, oauth_access_token, oauth_refresh_token \
         FROM user_identities WHERE method = 'github' AND issuer = $1 AND external_id = '1001'",
    )
    .bind(ISSUER)
    .fetch_one(&pool)
    .await
    .expect("github row");
    assert_eq!(row.get::<Uuid, _>("user_id"), alice);
    assert!(row.get::<String, _>("oauth_access_token").is_empty());
    assert!(row.get::<String, _>("oauth_refresh_token").is_empty());

    let duplicate = store
        .bind_identity(bob, "bob@example.com", ISSUER, "1001", &claims("bob"))
        .await;
    assert!(matches!(duplicate, Err(StoreError::Conflict(_))));
    let second_for_alice = store
        .bind_identity(alice, "ada@example.com", ISSUER, "2002", &claims("ada-two"))
        .await;
    assert!(matches!(second_for_alice, Err(StoreError::Conflict(_))));

    sqlx::query("UPDATE users SET email = 'changed@example.com' WHERE id = $1")
        .bind(bob)
        .execute(&pool)
        .await
        .expect("change email");
    let changed = store
        .bind_identity(bob, "bob@example.com", ISSUER, "3003", &claims("bob-three"))
        .await;
    assert!(matches!(changed, Err(StoreError::Conflict(_))));
}

#[tokio::test]
async fn concurrent_conversion_binds_have_one_winner() {
    let Some((_pg, _db, _store, pool)) = test_store("github-conversion-race").await else {
        return;
    };
    let user = seed_password_user(&pool, "race@example.com", "race").await;
    let first = std::sync::Arc::new(PgGithubStore::new(pool.clone()));
    let second = std::sync::Arc::clone(&first);
    let first_claims = claims("race-one");
    let second_claims = claims("race-two");
    let (left, right) = tokio::join!(
        first.bind_identity(user, "race@example.com", ISSUER, "4001", &first_claims,),
        second.bind_identity(user, "race@example.com", ISSUER, "4002", &second_claims,),
    );
    assert!(
        left.is_ok() != right.is_ok(),
        "left={left:?} right={right:?}"
    );
    let count: i64 = sqlx::query_scalar(
        "SELECT count(*)::bigint FROM user_identities WHERE method = 'github' AND user_id = $1",
    )
    .bind(user)
    .fetch_one(&pool)
    .await
    .expect("identity count");
    assert_eq!(count, 1);
}
