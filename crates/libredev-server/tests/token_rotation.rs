//! Spec 35 section 6 step P5 gate: the token-hash keyring rotation service,
//! the re-hash metrics decorator, and the admin HTTP surface, all driven
//! against real Postgres.
//!
//! Wiring note (P5, new-files-only lane): `authn/mod.rs` does not declare
//! `rotation` yet, so this harness path-includes `authn/pg_store.rs` and
//! `authn/rotation/mod.rs`. The shims below re-export the live crate modules
//! so the included files' `crate::...` paths resolve to the exact types the
//! server uses; the shims disappear when the mount lines in
//! `authn/rotation/HANDOFFS.md` land. Runtime-composed test SQL is wrapped
//! in `sqlx::AssertSqlSafe` per repo rules.

use std::{sync::Arc, time::Duration};

use chrono::Utc;
use libredev_crypto::ring::{self, FEATURE_TOKEN_HASH, KeyEntry, KeyRing, SequenceState};
use libredev_db::{FreshDb, MigrateDirection, TestPg, bundled_migrations, migrate};
use uuid::Uuid;

use libredev_server::{ApiError, AppState, ServerOptions, shutdown::NoopRegistry};

// ---------------------------------------------------------------------------
// Include shim: included sources resolve `crate::authn::{store,tokens,
// passwords,middleware,pg_store}`, `crate::{AppState,ApiError}`,
// `crate::audit`, and `crate::authorization::{guard,model}`; re-exporting
// the real modules keeps both views on identical types.
// ---------------------------------------------------------------------------
#[allow(unused_imports)]
mod authn {
    pub mod store {
        pub use libredev_server::authn::store::*;
    }
    pub mod tokens {
        pub use libredev_server::authn::tokens::*;
    }
    pub mod passwords {
        pub use libredev_server::authn::passwords::*;
    }
    pub mod middleware {
        pub use libredev_server::authn::middleware::*;
    }
    pub mod pg_store {
        pub use crate::pg_store::*;
    }
}

mod audit {
    pub use libredev_server::audit::*;
}

mod authorization {
    pub use libredev_server::authorization::invalidate_role_cache;
    pub mod guard {
        pub use libredev_server::authorization::guard::*;
    }
    pub mod model {
        pub use libredev_server::authorization::model::*;
    }
}

// Owner-role seeding and the role cache live outside authn; the shim gives
// the path-included `pg_store.rs` the same crate-root paths it sees in lib.
mod users {
    pub mod bootstrap {
        pub use libredev_server::users::bootstrap::seed_first_owner_tx;
    }
}

#[path = "../src/authn/pg_store.rs"]
#[allow(dead_code)]
mod pg_store;
#[path = "../src/authn/rotation/mod.rs"]
#[allow(dead_code)]
mod rotation;

use authn::{
    passwords::{Argon2Params, PasswordHasher},
    store::{
        Amr, AuthMethod, AuthStore, InMemoryAuthStore, NewToken, Role, TokenKind, TokenRecord,
        UserRecord,
    },
    tokens,
    tokens::TokenHasher,
};
use pg_store::PgAuthStore;
use rotation::{MeteredAuthStore, RotationError, RotationMetrics, RotationService};

// ---------------------------------------------------------------------------
// Harness (mirrors tests/pg_auth_store.rs: real Postgres, fresh migrated
// database, alive for the whole test case).
// ---------------------------------------------------------------------------

async fn migrated_pool(pg: &TestPg, tag: &str) -> (FreshDb, sqlx::PgPool) {
    let db = pg.fresh_db(tag).await.expect("fresh database");
    let pool = db.pool().await.expect("pool for fresh database");
    let migrations = bundled_migrations().expect("bundled migrations");
    migrate(&pool, &migrations, MigrateDirection::Up)
        .await
        .expect("apply bundled migrations");
    (db, pool)
}

async fn create_user(store: &dyn AuthStore, tag: &str, role: Role) -> UserRecord {
    store
        .create_user(&format!("{tag}@example.com"), tag, "phc:stored", role)
        .await
        .expect("create user")
}

fn new_token(
    user_id: Uuid,
    kind: TokenKind,
    hashed_secret: String,
    lifetime_secs: i64,
) -> NewToken {
    NewToken {
        user_id,
        kind,
        hashed_secret,
        scopes: vec!["libredev:all".to_owned()],
        name: format!("{kind:?}-rotation-case"),
        lifetime_secs,
        absolute_lifetime_secs: None,
        auth_method: AuthMethod::Password,
        amr: Amr::PWD,
        pending_mfa: false,
        csrf_token: None,
    }
}

/// Seed the keyring the same way boot does, then create one PAT whose row
/// is hashed under sequence 1. Returns `(token_id, secret)`.
async fn seed_booted_token(
    pool: &sqlx::PgPool,
    root: &[u8; 32],
    tag: &str,
) -> (PgAuthStore, String, String) {
    let store = PgAuthStore::connect_durable(pool.clone(), root)
        .await
        .expect("durable boot");
    let user = create_user(&store, tag, Role::Member).await;
    let hasher = TokenHasher::from_root_key(root);
    let (id, secret, _full) = tokens::mint("pat").expect("mint");
    store
        .create_token(
            &id,
            new_token(
                user.id,
                TokenKind::Pat,
                hasher.hash_secret(&secret).expect("hash"),
                3600,
            ),
        )
        .await
        .expect("create token under sequence 1");
    (store, id, secret)
}

async fn row_deletes_at(pool: &sqlx::PgPool, sequence: i32) -> Option<chrono::DateTime<Utc>> {
    sqlx::query(sqlx::AssertSqlSafe(
        "SELECT deletes_at FROM encryption_keys WHERE feature = 'token_hash' AND sequence = $1",
    ))
    .bind(sequence)
    .fetch_optional(pool)
    .await
    .expect("read row")
    .and_then(|row| {
        sqlx::Row::try_get::<Option<chrono::DateTime<Utc>>, _>(&row, "deletes_at").expect("col")
    })
}

async fn row_sequence(pool: &sqlx::PgPool, token_id: &str) -> u32 {
    let bytes: Vec<u8> = sqlx::query(sqlx::AssertSqlSafe(
        "SELECT hashed_secret FROM api_keys WHERE token_id = $1",
    ))
    .bind(token_id)
    .fetch_one(pool)
    .await
    .map(|row| sqlx::Row::try_get::<Vec<u8>, _>(&row, "hashed_secret").expect("col"))
    .expect("token row");
    u32::from_be_bytes(bytes[..4].try_into().expect("sequence prefix"))
}

// ---------------------------------------------------------------------------
// Service layer against real Postgres.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn rotate_rehash_retire_lifecycle_on_real_postgres() {
    let pg = TestPg::start().await.expect("real Postgres");
    let (_db, pool) = migrated_pool(&pg, "rotlifecycle").await;
    let root = [3u8; 32];
    let (store, id, secret) = seed_booted_token(&pool, &root, "rotlifecycle").await;

    let service = RotationService::new(pool.clone(), None);
    let outcome = service
        .rotate(Duration::from_secs(3600))
        .await
        .expect("first rotate");
    assert_eq!(outcome.signing_sequence, 2);
    assert_eq!(outcome.superseded, Some(1));
    assert!(outcome.superseded_deletes_at.is_some());
    assert_eq!(outcome.verifying, vec![1, 2]);
    assert_eq!(outcome.unreadable, [] as [u32; 0]);

    // Sequence 1 keeps a future schedule; sequence 2 rows are live without
    // one (spec 35 section 6.3: the old key stays verifying until then).
    let scheduled = row_deletes_at(&pool, 1).await.expect("row 1 scheduled");
    assert!(scheduled > Utc::now());
    assert!(row_deletes_at(&pool, 2).await.is_none());

    // The old token still verifies through the reloaded ring, and the
    // verify slides its row onto sequence 2 (spec 35 section 3.3).
    let ring_two = PgAuthStore::load_token_hash_ring(&pool)
        .await
        .expect("load ring");
    let rotated = PgAuthStore::new(pool.clone(), Arc::new(ring_two));
    let record = rotated
        .find_token_by_id(&id)
        .await
        .expect("find")
        .expect("row");
    assert!(rotated.verify_token_secret(&record, &secret).await);
    assert_eq!(row_sequence(&pool, &id).await, 2);

    // The state view sees the moved row and the retiring sequence.
    let state = service.state().await.expect("state");
    assert_eq!(state.signing, Some(2));
    assert_eq!(state.tokens_by_sequence, vec![(2, 1)]);

    // Retiring sequence 1 is now allowed (no rows carry it) and lands
    // immediately; a row freshly hashed under sequence 1 stops verifying.
    let retired = service.retire(1).await.expect("retire sequence 1");
    assert!(retired.deletes_at <= Utc::now());
    assert!(row_deletes_at(&pool, 1).await.is_some());

    let stale_hasher = TokenHasher::from_root_key(&root);
    let (stale_id, stale_secret, _) = tokens::mint("pat").expect("mint");
    let user = create_user(&store, "rotlifecycle2", Role::Member).await;
    store
        .create_token(
            &stale_id,
            new_token(
                user.id,
                TokenKind::Pat,
                stale_hasher.hash_secret(&stale_secret).expect("hash"),
                3600,
            ),
        )
        .await
        .expect("row under the retired sequence");
    let ring_after_retire = PgAuthStore::load_token_hash_ring(&pool)
        .await
        .expect("reload");
    let after = PgAuthStore::new(pool.clone(), Arc::new(ring_after_retire));
    let stale_record = after
        .find_token_by_id(&stale_id)
        .await
        .expect("find")
        .expect("row");
    assert!(
        !after
            .verify_token_secret(&stale_record, &stale_secret)
            .await,
        "a retired sequence's rows stop verifying (spec 35 3.2)"
    );

    // Refusals on the same database.
    assert!(matches!(
        service.retire(2).await,
        Err(RotationError::RefusesSigning(2))
    ));
    assert!(matches!(
        service.retire(99).await,
        Err(RotationError::UnknownSequence(99))
    ));
    // Sequence 1 now carries a row again, so even a non-signing sequence
    // with references is refused; the freshly created stale row blocks it.
    assert!(matches!(
        service.retire(1).await,
        Err(RotationError::TokensExist {
            sequence: 1,
            count: 1
        })
    ));
}

#[tokio::test]
async fn rotate_announces_each_retirement_exactly_once() {
    let pg = TestPg::start().await.expect("real Postgres");
    let (_db, pool) = migrated_pool(&pg, "rotannounce").await;
    PgAuthStore::seed_token_hash_ring(&pool, &[3u8; 32])
        .await
        .expect("seed");
    let service = RotationService::new(pool.clone(), None);

    let first = service
        .rotate(Duration::from_secs(3600))
        .await
        .expect("rotate to 2");
    let announced = row_deletes_at(&pool, 1).await.expect("scheduled");

    let second = service
        .rotate(Duration::from_secs(3600))
        .await
        .expect("rotate to 3");
    assert_eq!(second.signing_sequence, 3);
    assert_eq!(second.superseded, Some(2));
    assert_eq!(
        row_deletes_at(&pool, 1).await.expect("still scheduled"),
        announced,
        "the second rotate must not re-announce the first retirement (spec 35 6.3)"
    );
    assert_eq!(first.verifying.len(), 2);
    assert_eq!(second.verifying, vec![1, 2, 3]);
    assert!(
        row_deletes_at(&pool, 2)
            .await
            .expect("sequence 2 scheduled")
            > announced,
        "sequence 2's schedule was announced later than sequence 1's"
    );

    let state = service.state().await.expect("state");
    assert_eq!(state.signing, Some(3));
    let states: Vec<_> = state
        .sequences
        .iter()
        .map(|status| (status.sequence, status.state))
        .collect();
    assert_eq!(
        states,
        vec![
            (1, SequenceState::Retiring),
            (2, SequenceState::Retiring),
            (3, SequenceState::Active),
        ]
    );
}

#[tokio::test]
async fn rotate_window_is_bounded() {
    let pg = TestPg::start().await.expect("real Postgres");
    let (_db, pool) = migrated_pool(&pg, "rotwindow").await;
    PgAuthStore::seed_token_hash_ring(&pool, &[3u8; 32])
        .await
        .expect("seed");
    let service = RotationService::new(pool.clone(), None);
    assert!(matches!(
        service
            .rotate(Duration::from_secs(rotation::MAX_KEEP_OLD_SECS + 1))
            .await,
        Err(RotationError::Validation(_))
    ));
    service
        .rotate(Duration::from_secs(rotation::MAX_KEEP_OLD_SECS))
        .await
        .expect("the bound itself is allowed");
}

#[tokio::test]
async fn metered_store_counts_rehash_success_and_failure() {
    let pg = TestPg::start().await.expect("real Postgres");
    let (_db, pool) = migrated_pool(&pg, "rotmetered").await;
    let root = [3u8; 32];
    PgAuthStore::seed_token_hash_ring(&pool, &root)
        .await
        .expect("seed");

    let registry = prometheus::Registry::new();
    let metrics = Arc::new(RotationMetrics::install(&registry).expect("install"));
    let key_two = ring::first_boot_secret(&[9u8; 32]);
    let metered_ring = Arc::new(
        KeyRing::new([
            KeyEntry::new(FEATURE_TOKEN_HASH, 1, *ring::first_boot_secret(&root)),
            KeyEntry::new(FEATURE_TOKEN_HASH, 2, *key_two),
        ])
        .expect("two-sequence ring"),
    );
    let metered = MeteredAuthStore::new(pool.clone(), metered_ring, Arc::clone(&metrics));

    // Success path: a real row hashed under sequence 1 verifies, slides to
    // sequence 2, and the confirmation read sees the moved bytes.
    let user = create_user(&*metered, "rotmetered", Role::Member).await;
    let hasher = TokenHasher::from_root_key(&root);
    let (id, secret, _) = tokens::mint("pat").expect("mint");
    metered
        .create_token(
            &id,
            new_token(
                user.id,
                TokenKind::Pat,
                hasher.hash_secret(&secret).expect("hash"),
                3600,
            ),
        )
        .await
        .expect("create row under sequence 1");
    let record = metered
        .find_token_by_id(&id)
        .await
        .expect("find")
        .expect("row");
    assert!(metered.verify_token_secret(&record, &secret).await);
    let snapshot = metrics.snapshot();
    assert_eq!(snapshot.rehashed_total, 1, "the landed re-hash is counted");
    assert_eq!(snapshot.rehash_failed_total, 0);

    // Failure path: verification succeeds for a row the database does not
    // have, so the best-effort write lands nowhere and the confirmation
    // read reports it (spec 35 3.3: auth passes, operators see the miss).
    let missing = TokenRecord {
        id: "tok_absent_for_rotation_test".to_owned(),
        user_id: Uuid::new_v4(),
        kind: TokenKind::Pat,
        hashed_secret: hasher.hash_secret(&secret).expect("hash"),
        scopes: Vec::new(),
        name: "absent".to_owned(),
        created_at: Utc::now(),
        lifetime_secs: 3600,
        last_used_at: None,
        last_used_ip: None,
        expires_at: Utc::now() + chrono::Duration::hours(1),
        absolute_expires_at: None,
        auth_method: AuthMethod::Token,
        amr: Amr::default(),
        revoked_at: None,
        csrf_token: None,
        pending_mfa: false,
    };
    assert!(
        metered.verify_token_secret(&missing, &secret).await,
        "verification still succeeds when only persistence is missing"
    );
    let snapshot = metrics.snapshot();
    assert_eq!(snapshot.rehashed_total, 1);
    assert_eq!(snapshot.rehash_failed_total, 1);

    // The by-sequence verify counter labels each attempt with the sequence
    // the stored hash carried: two verifications, both under sequence 1.
    // The spec-named token-count gauge (section 3.3) reflects the durable
    // count after an admin state view samples it.
    let service = RotationService::new(pool.clone(), Some(Arc::clone(&metrics)));
    service.state().await.expect("state samples the gauge");
    let rendered = prometheus::TextEncoder::new()
        .encode_to_string(&registry.gather())
        .expect("encode");
    assert!(
        rendered.contains("libredev_auth_token_verify_by_sequence_total{sequence=\"1\"} 2"),
        "counters: {rendered}"
    );
    assert!(
        rendered.contains("libredev_auth_token_hash_seq_total{seq=\"2\"} 1"),
        "token count gauge: {rendered}"
    );
}

#[tokio::test]
async fn tokens_by_sequence_skips_pre_keyring_rows() {
    let pg = TestPg::start().await.expect("real Postgres");
    let (_db, pool) = migrated_pool(&pg, "rotcounts").await;
    let root = [3u8; 32];
    let store = PgAuthStore::connect_durable(pool.clone(), &root)
        .await
        .expect("durable boot seeds and loads");
    let user = create_user(&store, "rotcounts", Role::Member).await;
    // A short legacy hash: too small to carry a sequence prefix, and it
    // must not skew the counts.
    sqlx::query(sqlx::AssertSqlSafe(
        "INSERT INTO api_keys (token_id, user_id, hashed_secret, kind, name, expires_at)
         VALUES ('tok_legacy', $1, '\\x4142', 'pat', 'legacy', now() + interval '1 hour')",
    ))
    .bind(user.id)
    .execute(&pool)
    .await
    .expect("legacy row");
    let service = RotationService::new(pool.clone(), None);
    service
        .rotate(Duration::from_secs(3600))
        .await
        .expect("rotate");
    let state = service.state().await.expect("state");
    assert!(
        state.tokens_by_sequence.is_empty(),
        "rows without a 4-byte prefix are skipped: {:?}",
        state.tokens_by_sequence
    );
}

// ---------------------------------------------------------------------------
// Admin HTTP surface (axum oneshot; InMemoryAuthStore keeps the auth
// identity layer, Postgres keeps the keyring and the audit trail).
// ---------------------------------------------------------------------------

#[tokio::test]
async fn rotation_admin_endpoints_owner_member_and_audit() {
    use axum::Router;
    use libredev_server::authn::AuthService;

    let pg = TestPg::start().await.expect("real Postgres");
    let (_db, pool) = migrated_pool(&pg, "rotapi").await;
    PgAuthStore::seed_token_hash_ring(&pool, &[3u8; 32])
        .await
        .expect("seed");

    let config = libredev_config::Deployment::default();
    let store = Arc::new(InMemoryAuthStore::new());
    let service = AuthService::with_hashers(
        Arc::clone(&store) as Arc<dyn AuthStore>,
        &config,
        PasswordHasher::new(Argon2Params::test_default()),
        TokenHasher::test_default(),
    );
    let state = AppState::with_options(
        config,
        ServerOptions::default(),
        Some(pool.clone()),
        Arc::new(NoopRegistry),
    );
    let app = rotation::mount(Router::new())
        .layer(axum::Extension(service))
        .with_state(state);

    // Owner with a bearer PAT: rotate is allowed and lands on the keyring.
    let owner = create_user(store.as_ref(), "rotowner", Role::Owner).await;
    let (owner_id, owner_secret, full) = tokens::mint("pat").expect("mint");
    store
        .create_token(
            &owner_id,
            new_token(
                owner.id,
                TokenKind::Pat,
                TokenHasher::test_default()
                    .hash_secret(&owner_secret)
                    .expect("hash"),
                3600,
            ),
        )
        .await
        .expect("owner token");
    let bearer = format!("Bearer {full}");

    let response = send(
        &app,
        "POST",
        "/auth/tokens/keys/rotate",
        serde_json::json!({ "keep_old_seconds": 3600 }),
        &[
            ("authorization", &bearer),
            ("content-type", "application/json"),
        ],
    )
    .await;
    assert_eq!(
        response.status(),
        axum::http::StatusCode::OK,
        "owner rotate"
    );
    let body: serde_json::Value = body_json(response).await;
    assert_eq!(body["signing_sequence"], 2);
    assert_eq!(body["superseded"], 1);
    assert!(
        !body.to_string().contains("secret"),
        "the rotate response carries no key material: {body}"
    );

    // GET state: lifecycle plus live counters when metrics are installed.
    let response = send(
        &app,
        "GET",
        "/auth/tokens/keys",
        serde_json::Value::Null,
        &[("authorization", &bearer)],
    )
    .await;
    assert_eq!(response.status(), axum::http::StatusCode::OK);
    let state_body: serde_json::Value = body_json(response).await;
    assert_eq!(state_body["signing"], 2);
    assert!(
        state_body["rehash"].is_null(),
        "no metrics extension wired in this router"
    );

    // Retiring the signing sequence is refused (409).
    let response = send(
        &app,
        "POST",
        "/auth/tokens/keys/retire",
        serde_json::json!({ "sequence": 2 }),
        &[
            ("authorization", &bearer),
            ("content-type", "application/json"),
        ],
    )
    .await;
    assert_eq!(response.status(), axum::http::StatusCode::CONFLICT);

    // Rotate once more, then retire the now-superseded sequence 1: no PG
    // token rows reference it (auth users live in the in-memory store).
    let response = send(
        &app,
        "POST",
        "/auth/tokens/keys/rotate",
        serde_json::json!({}),
        &[
            ("authorization", &bearer),
            ("content-type", "application/json"),
        ],
    )
    .await;
    assert_eq!(response.status(), axum::http::StatusCode::OK);
    let response = send(
        &app,
        "POST",
        "/auth/tokens/keys/retire",
        serde_json::json!({ "sequence": 1 }),
        &[
            ("authorization", &bearer),
            ("content-type", "application/json"),
        ],
    )
    .await;
    assert_eq!(
        response.status(),
        axum::http::StatusCode::OK,
        "retire sequence 1"
    );

    // A member without the deployment wildcard gets the canonical 403.
    let member = create_user(store.as_ref(), "rotmember", Role::Member).await;
    let (member_id, member_secret, member_full) = tokens::mint("pat").expect("mint");
    store
        .create_token(
            &member_id,
            new_token(
                member.id,
                TokenKind::Pat,
                TokenHasher::test_default()
                    .hash_secret(&member_secret)
                    .expect("hash"),
                3600,
            ),
        )
        .await
        .expect("member token");
    let member_bearer = format!("Bearer {member_full}");
    let response = send(
        &app,
        "POST",
        "/auth/tokens/keys/rotate",
        serde_json::json!({}),
        &[
            ("authorization", &member_bearer),
            ("content-type", "application/json"),
        ],
    )
    .await;
    assert_eq!(response.status(), axum::http::StatusCode::FORBIDDEN);

    // Unauthenticated requests are 401 before any rotation work.
    let response = send(
        &app,
        "GET",
        "/auth/tokens/keys",
        serde_json::Value::Null,
        &[],
    )
    .await;
    assert_eq!(response.status(), axum::http::StatusCode::UNAUTHORIZED);

    // Audit trail: one create per rotate, one delete per retire, on the
    // extension resource type, without key material in the diff.
    let rows = sqlx::query(sqlx::AssertSqlSafe(
        "SELECT action, resource_id FROM audit_logs WHERE resource_type = 'encryption_key' ORDER BY created_at",
    ))
    .fetch_all(&pool)
    .await
    .expect("audit rows");
    let actions: Vec<String> = rows
        .iter()
        .map(|row| sqlx::Row::try_get::<String, _>(row, "action").expect("action"))
        .collect();
    assert_eq!(actions, vec!["create", "create", "delete"]);
    let targets: Vec<String> = rows
        .iter()
        .map(|row| sqlx::Row::try_get::<String, _>(row, "resource_id").expect("resource_id"))
        .collect();
    assert_eq!(
        targets,
        vec!["token_hash/2", "token_hash/3", "token_hash/1"]
    );
}

async fn send(
    app: &axum::Router,
    method: &str,
    uri: &str,
    body: serde_json::Value,
    headers: &[(&str, &str)],
) -> axum::response::Response {
    use axum::{
        body::Body,
        http::{Method, Request},
    };
    use tower::ServiceExt;

    let mut builder = Request::builder()
        .method(Method::from_bytes(method.as_bytes()).expect("method"))
        .uri(uri);
    for (name, value) in headers {
        builder = builder.header(*name, *value);
    }
    let body_bytes = if body.is_null() {
        Vec::new()
    } else {
        body.to_string().into_bytes()
    };
    app.clone()
        .oneshot(builder.body(Body::from(body_bytes)).expect("request"))
        .await
        .expect("response")
}

async fn body_json(response: axum::response::Response) -> serde_json::Value {
    let bytes = axum::body::to_bytes(response.into_body(), 256 * 1024)
        .await
        .expect("body");
    serde_json::from_slice(&bytes).expect("json")
}
