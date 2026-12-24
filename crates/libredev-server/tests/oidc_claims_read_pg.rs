//! Postgres owner-scoped OIDC claims projection tests.

use serde_json::{Value, json};
use sqlx::PgPool;
use uuid::Uuid;

use libredev_db::{FreshDb, MigrateDirection, TestPg, bundled_migrations, migrate};
use libredev_server::oidc::store::{IdpTokens, OidcStore, PgOidcStore};

const ISSUER: &str = "https://claims-idp.example.com/";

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

async fn seed_user(pool: &PgPool, username: &str) -> Uuid {
    let user = Uuid::now_v7();
    sqlx::query("INSERT INTO users (id, username, email, status) VALUES ($1, $2, $3, 'active')")
        .bind(user)
        .bind(username)
        .bind(format!("{username}@example.com"))
        .execute(pool)
        .await
        .expect("seed user");
    user
}

async fn seed_identity(pool: &PgPool, user: Uuid, subject: &str, claims: Option<Value>) {
    sqlx::query(
        "INSERT INTO user_identities \
         (id, user_id, method, issuer, external_id, oauth_access_token, oauth_refresh_token, claims) \
         VALUES ($1, $2, 'oidc', $3, $4, $5, $6, $7)",
    )
    .bind(Uuid::now_v7())
    .bind(user)
    .bind(ISSUER)
    .bind(subject)
    .bind("column-access-canary")
    .bind("column-refresh-canary")
    .bind(claims)
    .execute(pool)
    .await
    .expect("seed identity");
}

#[tokio::test]
async fn pg_claims_projection_is_owner_scoped_empty_safe_and_refreshable() {
    let Some((_pg, _db, pool)) = test_pg("oidc_claims_read").await else {
        return;
    };
    let store = PgOidcStore::new(pool.clone());
    let alice = seed_user(&pool, "claims-pg-alice").await;
    let bob = seed_user(&pool, "claims-pg-bob").await;
    let empty = seed_user(&pool, "claims-pg-empty").await;
    let alice_claims = json!({"sub": "alice-sub", "marker": "alice", "nested": [1, true]});
    let bob_claims = json!({"sub": "bob-sub", "marker": "bob"});
    seed_identity(&pool, alice, "alice-sub", Some(alice_claims.clone())).await;
    seed_identity(&pool, bob, "bob-sub", Some(bob_claims.clone())).await;
    seed_identity(&pool, empty, "empty-sub", Some(json!({}))).await;

    assert_eq!(
        store
            .identity_claims_by_user(alice)
            .await
            .expect("alice claims"),
        Some(alice_claims.clone())
    );
    assert_eq!(
        store
            .identity_claims_by_user(bob)
            .await
            .expect("bob claims"),
        Some(bob_claims)
    );
    assert_eq!(
        store
            .identity_claims_by_user(empty)
            .await
            .expect("null claims"),
        Some(json!({})),
        "an empty claims object is not a non-OIDC account"
    );
    assert!(
        store
            .identity_claims_by_user(Uuid::now_v7())
            .await
            .expect("unknown owner")
            .is_none()
    );

    let refreshed = json!({"sub": "alice-sub", "marker": "refreshed", "groups": ["ops"]});
    store
        .refresh_identity(ISSUER, "alice-sub", &IdpTokens::default(), &refreshed)
        .await
        .expect("refresh claims");
    assert_eq!(
        store
            .identity_claims_by_user(alice)
            .await
            .expect("refreshed claims"),
        Some(refreshed)
    );

    // The projection and refresh do not expose or erase credential columns.
    let (access, refresh): (String, String) = sqlx::query_as(
        "SELECT oauth_access_token, oauth_refresh_token FROM user_identities \
         WHERE method = 'oidc' AND issuer = $1 AND external_id = 'alice-sub'",
    )
    .bind(ISSUER)
    .fetch_one(&pool)
    .await
    .expect("raw token columns");
    assert_eq!(access, "column-access-canary");
    assert_eq!(refresh, "column-refresh-canary");
}
