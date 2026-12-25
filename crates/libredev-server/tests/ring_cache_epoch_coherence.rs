//! Focused D1/D4 regressions for verification-cache and durable-ring coherence.
//!
//! WRITE-ONLY AUTHORING LANE: these tests were written but NOT RUN. They use
//! real PostgreSQL where durable epoch/backstop behavior is under test. Direct
//! UPDATE statements intentionally omit `pg_notify` to model a missed notify;
//! the retirement fault injection likewise isolates middleware cache behavior
//! from the reference-aware admin retirement guards owned by another lane.

use std::{
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use axum::http::{Method, StatusCode};
use chrono::{DateTime, Utc};
use libredev_crypto::ring::FEATURE_TOKEN_HASH;
use libredev_db::{FreshDb, MigrateDirection, TestPg, bundled_migrations, migrate};
use sqlx::Row as _;
use libredev_server::{
    audit::{AuditAction, AuditEvent, AuditRecorder, AuditResource, AuditResourceType, SqlAuditStore},
    authn::{
        AuthService, AuthStore, InMemoryAuthStore,
        passwords::{Argon2Params, PasswordHasher},
        pg_store::PgAuthStore,
        require_session,
        rotation::{self, RotationService, load_into_shared, refresh_shared, spawn_ring_listener},
        store::{Amr, AuthMethod, NewToken, Role, TokenKind},
        tokens::{self, TokenHasher},
    },
};

async fn migrated_pool(pg: &TestPg, tag: &str) -> (FreshDb, sqlx::PgPool) {
    let db = pg.fresh_db(tag).await.expect("fresh database");
    let pool = db.pool().await.expect("pool for fresh database");
    let migrations = bundled_migrations().expect("bundled migrations");
    migrate(&pool, &migrations, MigrateDirection::Up)
        .await
        .expect("apply bundled migrations");
    (db, pool)
}

fn recorder(pool: &sqlx::PgPool) -> AuditRecorder {
    AuditRecorder::new(Arc::new(SqlAuditStore::new(pool.clone()))).without_exporters()
}

fn rotate_audit(context: &rotation::RotateAuditContext<'_>) -> AuditEvent {
    AuditEvent::background(
        AuditAction::Create,
        AuditResource::new(
            AuditResourceType::from("encryption_key"),
            format!("token_hash/{}", context.signing_sequence),
        ),
    )
}

fn new_token(user_id: uuid::Uuid, hashed_secret: String) -> NewToken {
    NewToken {
        user_id,
        kind: TokenKind::Pat,
        hashed_secret,
        scopes: vec!["libredev:all".to_owned()],
        name: "ring-cache-coherence".to_owned(),
        lifetime_secs: 3_600,
        absolute_lifetime_secs: None,
        auth_method: AuthMethod::Token,
        amr: Amr::PWD,
        pending_mfa: false,
        csrf_token: None,
    }
}

fn service(store: Arc<dyn AuthStore>, hasher: TokenHasher) -> AuthService {
    AuthService::with_hashers(
        store,
        &libredev_config::Deployment::default(),
        PasswordHasher::new(Argon2Params::test_default()),
        hasher,
    )
}

async fn mint_memory_token(
    store: &Arc<InMemoryAuthStore>,
    hasher: &TokenHasher,
    tag: &str,
) -> (String, String) {
    let user = store
        .create_user(&format!("{tag}@example.com"), tag, "phc:stored", Role::Member)
        .await
        .expect("create memory user");
    let (id, secret, raw) = tokens::mint("pat").expect("mint memory PAT");
    store
        .create_token(
            &id,
            new_token(user.id, hasher.hash_secret(&secret).expect("hash memory PAT")),
        )
        .await
        .expect("create memory PAT");
    (id, raw)
}

async fn mint_durable_token(
    store: &PgAuthStore,
    hasher: &TokenHasher,
    tag: &str,
) -> (String, String) {
    let user = store
        .create_user(&format!("{tag}@example.com"), tag, "phc:stored", Role::Member)
        .await
        .expect("create durable user");
    let (id, secret, raw) = tokens::mint("pat").expect("mint durable PAT");
    store
        .create_token(
            &id,
            new_token(user.id, hasher.hash_secret(&secret).expect("hash durable PAT")),
        )
        .await
        .expect("create durable PAT");
    (id, raw)
}

async fn authentication_status(auth: &AuthService, raw: &str) -> StatusCode {
    let request = axum::http::Request::builder()
        .method(Method::GET)
        .uri("/")
        .header(axum::http::header::AUTHORIZATION, format!("Bearer {raw}"))
        .body(())
        .expect("request");
    let parts = request.into_parts().0;
    match require_session(auth, &parts).await {
        Ok(_) => StatusCode::OK,
        Err(error) => error.status(),
    }
}

async fn row_deletes_at(pool: &sqlx::PgPool, sequence: i32) -> Option<DateTime<Utc>> {
    sqlx::query(sqlx::AssertSqlSafe(
        "SELECT deletes_at FROM encryption_keys \
         WHERE feature = 'token_hash' AND sequence = $1",
    ))
    .bind(sequence)
    .fetch_one(pool)
    .await
    .expect("read deletes_at")
    .try_get("deletes_at")
    .expect("decode deletes_at")
}

fn system_time(value: DateTime<Utc>) -> SystemTime {
    let micros = u64::try_from(value.timestamp_micros()).expect("post-epoch test timestamp");
    UNIX_EPOCH + Duration::from_micros(micros)
}

async fn wait_until(label: &str, mut done: impl FnMut() -> bool) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while !done() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for {label}"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

#[tokio::test]
async fn cached_token_crossing_real_sequence_deadline_gets_401_after_refresh() {
    let pg = TestPg::start().await.expect("real Postgres");
    let (_db, pool) = migrated_pool(&pg, "ring_cache_deadline").await;
    PgAuthStore::seed_token_hash_ring(&pool, &[3u8; 32])
        .await
        .expect("seed sequence 1");
    sqlx::query(sqlx::AssertSqlSafe(
        "UPDATE encryption_keys SET deletes_at = now() + interval '5 seconds' \
         WHERE feature = 'token_hash' AND sequence = 1",
    ))
    .execute(&pool)
    .await
    .expect("schedule real sequence deadline");
    let deadline = row_deletes_at(&pool, 1)
        .await
        .expect("sequence deadline");

    // The identity row is in memory so this request uses the generation-aware
    // service cache; the ring itself is the REAL durable ring and refresher.
    let shared = load_into_shared(&pool, None).await.expect("load shared ring");
    let hasher = TokenHasher::with_shared_ring(Arc::clone(&shared));
    let store = Arc::new(InMemoryAuthStore::new());
    let (_id, raw) = mint_memory_token(&store, &hasher, "deadline").await;
    let auth = service(store, hasher);
    assert!(Utc::now() < deadline, "fixture reached its deadline too early");
    assert_eq!(
        authentication_status(&auth, &raw).await,
        StatusCode::OK,
        "the first request verifies and caches before deletes_at"
    );

    let remaining = (deadline - Utc::now())
        .to_std()
        .expect("positive deadline remainder");
    tokio::time::sleep(remaining + Duration::from_millis(100)).await;
    let changed = refresh_shared(&pool, None, &shared)
        .await
        .expect("refresh at the real deadline");
    assert!(
        !changed,
        "time alone leaves the durable row unchanged, so this refresh need not swap"
    );
    assert_eq!(
        authentication_status(&auth, &raw).await,
        StatusCode::UNAUTHORIZED,
        "the cache entry's sequence not_after bound must force re-verification"
    );
}

#[tokio::test]
async fn missed_notify_backstop_reloads_nonmaximum_pull_forward_and_secret_clear() {
    let pg = TestPg::start().await.expect("real Postgres");
    let (_db, pool) = migrated_pool(&pg, "ring_epoch_backstop").await;
    PgAuthStore::seed_token_hash_ring(&pool, &[3u8; 32])
        .await
        .expect("seed sequence 1");
    let shared = load_into_shared(&pool, None).await.expect("boot ring");
    let rotation = RotationService::new(pool.clone(), None)
        .with_audit(recorder(&pool))
        .with_shared_ring(Arc::clone(&shared));
    // Finish all notifying rotations BEFORE the listener exists, so no queued
    // fast-path notification can masquerade as backstop adoption below.
    rotation
        .rotate(Duration::from_secs(3_600), rotate_audit)
        .await
        .expect("rotate to sequence 2");
    rotation
        .rotate(Duration::from_secs(3_600), rotate_audit)
        .await
        .expect("rotate to sequence 3");
    let listener = spawn_ring_listener(
        pool.clone(),
        None,
        Arc::clone(&shared),
        Duration::from_millis(50),
    )
    .await
    .expect("start listener");
    // Allow connect/resync to finish. Every write below is direct SQL with no
    // NOTIFY, so only the periodic epoch comparison can adopt it.
    tokio::time::sleep(Duration::from_millis(250)).await;

    let first_before = row_deletes_at(&pool, 1)
        .await
        .expect("sequence 1 schedule");
    let maximum_before = row_deletes_at(&pool, 2)
        .await
        .expect("sequence 2 maximum schedule");
    let pulled = Utc::now() + chrono::Duration::minutes(30);
    assert!(pulled < first_before);
    assert!(pulled < maximum_before);
    // No rotation transaction and no NOTIFY: only the epoch backstop can see
    // this non-maximum pull-forward. The old max/count epoch stayed unchanged.
    sqlx::query(sqlx::AssertSqlSafe(
        "UPDATE encryption_keys SET deletes_at = $3 \
         WHERE feature = $1 AND sequence = $2",
    ))
    .bind(FEATURE_TOKEN_HASH)
    .bind(1_i32)
    .bind(pulled)
    .execute(&pool)
    .await
    .expect("silent non-maximum pull-forward");
    assert_eq!(row_deletes_at(&pool, 2).await, Some(maximum_before));
    let first_before = system_time(first_before);
    wait_until("backstop adoption of non-maximum pull-forward", || {
        shared
            .snapshot()
            .list_with_state(FEATURE_TOKEN_HASH, SystemTime::now())
            .into_iter()
            .find(|status| status.sequence == 1)
            .and_then(|status| status.deletes_at)
            .is_some_and(|actual| actual < first_before)
    })
    .await;

    // Clearing only secret presence leaves every aggregate in the old epoch
    // untouched, including max(deletes_at). The comprehensive fingerprint must
    // nevertheless trigger this missed-notify reload and retire sequence 1.
    sqlx::query(sqlx::AssertSqlSafe(
        "UPDATE encryption_keys SET secret = NULL \
         WHERE feature = 'token_hash' AND sequence = 1",
    ))
    .execute(&pool)
    .await
    .expect("silent material clear");
    wait_until("backstop adoption of secret NULL", || {
        shared.snapshot().entry(FEATURE_TOKEN_HASH, 1).is_none()
    })
    .await;
    assert_eq!(
        TokenHasher::with_shared_ring(Arc::clone(&shared)).active_sequence(),
        Some(3),
        "the signing sequence survives both silent mutations"
    );
    listener.abort();
}

#[tokio::test]
async fn durable_retirement_cannot_reuse_a_pre_retirement_cached_verification() {
    let pg = TestPg::start().await.expect("real Postgres");
    let (_db, pool) = migrated_pool(&pg, "ring_cache_durable_retire").await;
    PgAuthStore::seed_token_hash_ring(&pool, &[3u8; 32])
        .await
        .expect("seed sequence 1");
    let shared = load_into_shared(&pool, None).await.expect("boot ring");
    let store = Arc::new(PgAuthStore::new_shared(
        pool.clone(),
        Arc::clone(&shared),
    ));
    let hasher = TokenHasher::with_shared_ring(Arc::clone(&shared));
    let (_id, raw) = mint_durable_token(&store, &hasher, "durable-retire").await;
    let auth = service(store, hasher);
    assert_eq!(
        authentication_status(&auth, &raw).await,
        StatusCode::OK,
        "prime the verification path before retirement"
    );

    // Fault injection isolates the cache contract from the admin reference
    // guards: this committed row is exactly the cleared/retired shape a
    // mixed-version writer or missed-notify replica can present to the reader.
    sqlx::query(sqlx::AssertSqlSafe(
        "UPDATE encryption_keys SET secret = NULL, deletes_at = now() \
         WHERE feature = 'token_hash' AND sequence = 1",
    ))
    .execute(&pool)
    .await
    .expect("inject durable retirement");
    assert!(
        refresh_shared(&pool, None, &shared)
            .await
            .expect("adopt retirement")
    );
    assert_eq!(
        authentication_status(&auth, &raw).await,
        StatusCode::UNAUTHORIZED,
        "durable verification bypasses the old secret-cache hit after refresh"
    );
}
