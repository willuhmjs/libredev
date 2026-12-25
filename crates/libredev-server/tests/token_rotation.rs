//! Spec 35 sections 2.4 / 3 / 6 step P5 gate: the token-hash keyring
//! rotation lane driven against real Postgres, asserting the durable
//! contract end to end.
//!
//! Coverage map:
//!
//! - rotate → verify → slide → retire lifecycle on real rows, including the
//!   transactional audit trail the apply transaction writes;
//! - announce-once retirement schedules and the bounded keep-old window;
//! - the re-hash metrics decorator counters;
//! - the admin HTTP surface (authz + audit shape + no key material in
//!   responses);
//! - the at-rest envelope: REAL persisted bytes in `encryption_keys.secret`
//!   (legacy base64url seeds, `env1.<key_version>.<base64url>` rotations,
//!   transactional re-wrap of legacy rows, retirement clearing the secret
//!   and its embedded key version, and fail-closed refusal of tampered,
//!   unknown, or unreadable formats) — byte-level reads of the column, not
//!   DDL-comment or SQL-string assertions;
//! - atomicity (spec 18 section 2): injected audit-row and export-outbox
//!   failures roll the key mutation back, publish no live-ring swap, and
//!   leave a retry replanning to exactly one increment;
//! - live-ring adoption (spec 35 P5): two INDEPENDENT app states on one
//!   database propagate rotation and retirement through the epoch listener
//!   and backstop without reconstructing AuthService, the OAuth2-style
//!   hasher clone, or the provisioner-style `Arc<TokenHasher>`.
//!
//! The harness drives the published `libredev_server::authn::rotation`
//! surface directly (no path-include shims): what CI exercises here is the
//! same code the server runs. Runtime-composed test SQL is wrapped in
//! `sqlx::AssertSqlSafe` per repo rules.

use std::{sync::Arc, time::Duration};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::Utc;
use libredev_crypto::ring::{self, FEATURE_TOKEN_HASH, KeyEntry, KeyRing, SequenceState};
use libredev_db::{FreshDb, MigrateDirection, TestPg, bundled_migrations, migrate};
use uuid::Uuid;

use libredev_server::{
    AppState, ServerOptions,
    audit::{
        AuditAction, AuditEvent, AuditOutbox, AuditRecorder, AuditResource, AuditResourceType,
        SqlAuditStore,
    },
    authn::{
        AuthService, AuthStore, InMemoryAuthStore,
        passwords::{Argon2Params, PasswordHasher},
        pg_store::PgAuthStore,
        rotation::{
            self, MAX_KEEP_OLD_SECS, MeteredAuthStore, RotationError, RotationMetrics,
            RotationService, load_into_shared, spawn_ring_listener,
        },
        store::{Amr, AuthMethod, NewToken, Role, TokenKind, TokenRecord, UserRecord},
        tokens::{self, TokenHasher},
    },
    shutdown::NoopRegistry,
};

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

/// Plain recorder (audit rows, no export outbox): the half of the durable
/// assembly the rotation apply transaction writes through.
fn recorder(pool: &sqlx::PgPool) -> AuditRecorder {
    AuditRecorder::new(Arc::new(SqlAuditStore::new(pool.clone()))).without_exporters()
}

/// Recorder with the durable export outbox attached, mirroring
/// `AppState::with_options` for pooled assemblies.
fn recorder_with_outbox(pool: &sqlx::PgPool) -> AuditRecorder {
    AuditRecorder::new(Arc::new(SqlAuditStore::new(pool.clone())))
        .without_exporters()
        .with_outbox(Arc::new(AuditOutbox::new(pool.clone())))
}

/// Same event shape the production handlers build (extension resource type,
/// `token_hash/<sequence>` id), without the HTTP request context.
fn keyring_event(action: AuditAction, sequence: u32) -> AuditEvent {
    AuditEvent::background(
        action,
        AuditResource::new(
            AuditResourceType::from("encryption_key"),
            format!("token_hash/{sequence}"),
        ),
    )
}

/// Rotate audit-event builder mirroring the production handler: the event
/// names the freshly minted signing sequence.
fn rotate_audit(context: &rotation::RotateAuditContext<'_>) -> AuditEvent {
    keyring_event(AuditAction::Create, context.signing_sequence)
}

/// Boot-shaped rotation service WITHOUT the envelope keyring: mutations
/// require a transactional audit recorder, and rows keep the legacy
/// plain-base64url write format (the documented no-root-key escape hatch).
fn legacy_service(pool: &sqlx::PgPool) -> RotationService {
    RotationService::new(pool.clone(), None).with_audit(recorder(pool))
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

/// The EXACT persisted bytes of `encryption_keys.secret` (post-1.0 text),
/// straight from the column. `None` is the cleared state retirement leaves;
/// a missing row is a harness bug, so this reads `fetch_one`.
async fn row_secret(pool: &sqlx::PgPool, sequence: i32) -> Option<String> {
    sqlx::query(sqlx::AssertSqlSafe(
        "SELECT secret FROM encryption_keys WHERE feature = 'token_hash' AND sequence = $1",
    ))
    .bind(sequence)
    .fetch_one(pool)
    .await
    .map(|row| sqlx::Row::try_get::<Option<String>, _>(&row, "secret").expect("col"))
    .expect("row")
}

async fn set_row_secret(pool: &sqlx::PgPool, sequence: i32, secret: &str) {
    sqlx::query(sqlx::AssertSqlSafe(
        "UPDATE encryption_keys SET secret = $2 WHERE feature = 'token_hash' AND sequence = $1",
    ))
    .bind(sequence)
    .bind(secret)
    .execute(pool)
    .await
    .expect("tamper row");
}

async fn count_rows(pool: &sqlx::PgPool, sql: &'static str) -> i64 {
    let count: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(sql))
        .fetch_one(pool)
        .await
        .expect("count");
    count
}

async fn ring_row_count(pool: &sqlx::PgPool) -> i64 {
    count_rows(
        pool,
        "SELECT count(*)::bigint FROM encryption_keys WHERE feature = 'token_hash'",
    )
    .await
}

async fn audit_row_count(pool: &sqlx::PgPool) -> i64 {
    count_rows(
        pool,
        "SELECT count(*)::bigint FROM audit_logs WHERE resource_type = 'encryption_key'",
    )
    .await
}

/// Force every insert into `table` to fail (or stop failing) with a
/// table-scoped `CHECK (false)` gate. Postgres revalidates dependent plans,
/// so this injects a durable write failure through the exact production
/// code path (`SqlAuditStore::record_tx` / `AuditOutbox::enqueue_tx`) with
/// no test seam in the server itself.
async fn fail_gate(pool: &sqlx::PgPool, table: &str, on: bool) {
    let sql = if on {
        format!("ALTER TABLE {table} ADD CONSTRAINT {table}_fail_gate CHECK (false) NOT VALID")
    } else {
        format!("ALTER TABLE {table} DROP CONSTRAINT {table}_fail_gate")
    };
    sqlx::query(sqlx::AssertSqlSafe(sql))
        .execute(pool)
        .await
        .expect("toggle fail gate");
}

async fn wait_until(label: &str, mut done: impl FnMut() -> bool) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    while !done() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for {label}"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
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
    // Hash a second credential BEFORE either rotation or retirement, but do
    // not attempt its final insert until after sequence 1 material is cleared.
    let (stale_id, stale_secret, _) = tokens::mint("pat").expect("mint delayed credential");
    let stale_hash = TokenHasher::from_root_key(&root)
        .hash_secret(&stale_secret)
        .expect("pre-rotation delayed hash");

    let service = legacy_service(&pool);
    let outcome = service
        .rotate(Duration::from_secs(3600), rotate_audit)
        .await
        .expect("first rotate");
    assert_eq!(outcome.signing_sequence, 2);
    assert_eq!(outcome.superseded, Some(1));
    assert!(outcome.superseded_deletes_at.is_some());
    assert_eq!(outcome.verifying, vec![1, 2]);
    assert_eq!(outcome.unreadable, [] as [u32; 0]);

    // A no-envelope-keyring assembly keeps writing the legacy plain form
    // (the documented escape hatch); the envelope contract is asserted in
    // `envelope_rows_are_the_persisted_shape_and_retirement_clears_them`.
    let new_row = row_secret(&pool, 2).await.expect("sequence 2 material");
    assert!(!new_row.starts_with("env1."));
    assert_eq!(URL_SAFE_NO_PAD.decode(&new_row).expect("base64").len(), 32);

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
    // immediately. A delayed mint that hashed sequence 1 before retirement
    // is rejected instead of fabricating a live row with cleared material.
    let retired = service
        .retire(1, |_| keyring_event(AuditAction::Delete, 1))
        .await
        .expect("retire sequence 1");
    assert!(retired.deletes_at <= Utc::now());
    assert!(row_deletes_at(&pool, 1).await.is_some());
    assert_eq!(
        row_secret(&pool, 1).await,
        None,
        "retirement clears the key material (and its embedded key version) \
         with the schedule, in the same transaction"
    );

    let user = create_user(&store, "rotlifecycle2", Role::Member).await;
    let stale = match store
        .create_token(
            &stale_id,
            new_token(
                user.id,
                TokenKind::Pat,
                stale_hash,
                3600,
            ),
        )
        .await
    {
        Err(error) => error,
        Ok(_) => panic!("a stale-sequence mint must be rejected"),
    };
    assert!(matches!(stale, libredev_server::authn::store::StoreError::Conflict(_)));
    assert!(
        store
            .find_token_by_id(&stale_id)
            .await
            .expect("find rejected mint")
            .is_none(),
        "rejection rolls back the credential insert"
    );

    // Retry with a freshly computed hash under the durable signing sequence;
    // the rolled-back id is reusable and the returned credential has live
    // material. Remove this retry row to keep the later guard count focused.
    let current_ring = PgAuthStore::load_token_hash_ring(&pool)
        .await
        .expect("load current signing ring");
    let current_hasher = TokenHasher::with_ring(current_ring);
    store
        .create_token(
            &stale_id,
            new_token(
                user.id,
                TokenKind::Pat,
                current_hasher
                    .hash_secret(&stale_secret)
                    .expect("fresh hash for retry"),
                3600,
            ),
        )
        .await
        .expect("retry with the current sequence");
    assert_eq!(row_sequence(&pool, &stale_id).await, 2);
    sqlx::query(sqlx::AssertSqlSafe("DELETE FROM api_keys WHERE token_id = $1"))
        .bind(&stale_id)
        .execute(&pool)
        .await
        .expect("remove retry row");

    // Refusals on the same database.
    assert!(matches!(
        service
            .retire(2, |_| keyring_event(AuditAction::Delete, 2))
            .await,
        Err(RotationError::RefusesSigning(2))
    ));
    assert!(matches!(
        service
            .retire(99, |_| keyring_event(AuditAction::Delete, 99))
            .await,
        Err(RotationError::UnknownSequence(99))
    ));
    // Retiring the already-retired sequence is `UnknownSequence`: once its
    // material is cleared the row leaves the ring loader entirely — there
    // is nothing left to retire and nothing left to verify with.
    assert!(matches!(
        service
            .retire(1, |_| keyring_event(AuditAction::Delete, 1))
            .await,
        Err(RotationError::UnknownSequence(1))
    ));

    // Mint while sequence 2 is still signing, then rotate once more. The
    // now-retiring row is a reachable pre-rotation population, not a stale
    // post-rotation insert: the reference guard must refuse forced retirement
    // before the schedule is pulled or any material is cleared.
    let ring_signing_two = PgAuthStore::load_token_hash_ring(&pool)
        .await
        .expect("load signing sequence 2");
    let row_two_hasher = TokenHasher::with_ring(ring_signing_two);
    let (busy_id, busy_secret, _) = tokens::mint("pat").expect("mint");
    let busy_user = create_user(&store, "rotlifecycle3", Role::Member).await;
    store
        .create_token(
            &busy_id,
            new_token(
                busy_user.id,
                TokenKind::Pat,
                row_two_hasher
                    .hash_secret(&busy_secret)
                    .expect("hash under sequence 2"),
                3600,
            ),
        )
        .await
        .expect("row under sequence 2 before rotation");
    assert_eq!(row_sequence(&pool, &busy_id).await, 2);
    let third = service
        .rotate(Duration::from_secs(3600), rotate_audit)
        .await
        .expect("rotate to 3");
    assert_eq!(third.signing_sequence, 3);
    assert!(matches!(
        service
            .retire(2, |_| keyring_event(AuditAction::Delete, 2))
            .await,
        Err(RotationError::TokensExist {
            sequence: 2,
            count: 1
        })
    ));
    assert!(
        row_secret(&pool, 2).await.is_some(),
        "the refusal cleared nothing"
    );

    // The audit rows rode the mutation transactions: create per rotate,
    // delete per retire, no key material anywhere in them.
    let actions: Vec<String> = sqlx::query(sqlx::AssertSqlSafe(
        "SELECT action FROM audit_logs WHERE resource_type = 'encryption_key' ORDER BY created_at",
    ))
    .fetch_all(&pool)
    .await
    .expect("audit rows")
    .iter()
    .map(|row| sqlx::Row::try_get::<String, _>(row, "action").expect("action"))
    .collect();
    assert_eq!(actions, vec!["create", "delete", "create"]);

    // No key material slipped into the audit trail either: the new signing
    // secret's persisted bytes appear in no `diff` JSON of any row.
    let leaked: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(
        "SELECT count(*)::bigint FROM audit_logs
         WHERE resource_type = 'encryption_key' AND diff::text LIKE '%' || $1 || '%'",
    ))
    .bind(&new_row)
    .fetch_one(&pool)
    .await
    .expect("diff scan");
    assert_eq!(leaked, 0, "audit diffs must never carry key material");
}

#[tokio::test]
async fn rotate_announces_each_retirement_exactly_once() {
    let pg = TestPg::start().await.expect("real Postgres");
    let (_db, pool) = migrated_pool(&pg, "rotannounce").await;
    PgAuthStore::seed_token_hash_ring(&pool, &[3u8; 32])
        .await
        .expect("seed");
    let service = legacy_service(&pool);

    let first = service
        .rotate(Duration::from_secs(3600), rotate_audit)
        .await
        .expect("rotate to 2");
    let announced = row_deletes_at(&pool, 1).await.expect("scheduled");

    let second = service
        .rotate(Duration::from_secs(3600), rotate_audit)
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
    let service = legacy_service(&pool);
    assert!(matches!(
        service
            .rotate(Duration::from_secs(MAX_KEEP_OLD_SECS + 1), rotate_audit)
            .await,
        Err(RotationError::Validation(_))
    ));
    service
        .rotate(Duration::from_secs(MAX_KEEP_OLD_SECS), rotate_audit)
        .await
        .expect("the bound itself is allowed");
}

#[tokio::test]
async fn mutations_refuse_without_a_transactional_audit_recorder() {
    // The NotWired guard is the durable precondition, not a nicety: a key
    // change nobody can audit is refused BEFORE any write is attempted.
    let pg = TestPg::start().await.expect("real Postgres");
    let (_db, pool) = migrated_pool(&pg, "rotnotwired").await;
    PgAuthStore::seed_token_hash_ring(&pool, &[3u8; 32])
        .await
        .expect("seed");
    let unrecorded = RotationService::new(pool.clone(), None);
    assert!(matches!(
        unrecorded
            .rotate(Duration::from_secs(3600), rotate_audit)
            .await,
        Err(RotationError::NotWired)
    ));
    assert!(matches!(
        unrecorded
            .retire(1, |_| keyring_event(AuditAction::Delete, 1))
            .await,
        Err(RotationError::NotWired)
    ));
    assert_eq!(ring_row_count(&pool).await, 1, "refusal wrote no key row");
}

#[tokio::test]
async fn metered_store_counts_rehash_success_and_failure() {
    let pg = TestPg::start().await.expect("real Postgres");
    let (_db, pool) = migrated_pool(&pg, "rotmetered").await;
    let root = [3u8; 32];
    PgAuthStore::seed_token_hash_ring(&pool, &root)
        .await
        .expect("seed");

    // Mint while sequence 1 is signing, then perform a REAL durable rotation.
    // This is the reachable stale-row population; no hash is inserted under a
    // sequence after that sequence has stopped signing.
    let setup_ring = Arc::new(PgAuthStore::load_token_hash_ring(&pool).expect("load seq 1"));
    let setup = PgAuthStore::new(pool.clone(), setup_ring);
    let user = create_user(&setup, "rotmetered", Role::Member).await;
    let hasher = TokenHasher::from_root_key(&root);
    let (id, secret, _) = tokens::mint("pat").expect("mint");
    setup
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
    legacy_service(&pool)
        .rotate(Duration::from_secs(3600), rotate_audit)
        .await
        .expect("rotate to sequence 2");

    let registry = prometheus::Registry::new();
    let metrics = Arc::new(RotationMetrics::install(&registry).expect("install"));
    let metered_ring = Arc::new(PgAuthStore::load_token_hash_ring(&pool).expect("load seq 2"));
    let metered = MeteredAuthStore::new(pool.clone(), metered_ring, Arc::clone(&metrics));

    // Success path: the pre-rotation row verifies, slides to the durable
    // signing sequence 2, and the confirmation read sees the moved bytes.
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
    let service = legacy_service(&pool);
    service
        .rotate(Duration::from_secs(3600), rotate_audit)
        .await
        .expect("rotate");
    let state = service.state().await.expect("state");
    assert!(
        state.tokens_by_sequence.is_empty(),
        "rows without a 4-byte prefix are skipped: {:?}",
        state.tokens_by_sequence
    );
}

#[tokio::test]
async fn expired_sweep_and_forced_retire_preserve_api_key_references() {
    let pg = TestPg::start().await.expect("real Postgres");
    let (_db, pool) = migrated_pool(&pg, "rotapirefs").await;
    let root = [3u8; 32];
    let (_store, id, _secret) = seed_booted_token(&pool, &root, "rotapirefs").await;
    let service = legacy_service(&pool);
    service
        .rotate(Duration::from_secs(3600), rotate_audit)
        .await
        .expect("rotate to sequence 2");

    // Reach sequence 1's deadline with its API-key row still present, then
    // run an unrelated rotation. This is reachable without bypassing either
    // the mint guard or the retirement guard.
    sqlx::query(sqlx::AssertSqlSafe(
        "UPDATE encryption_keys SET deletes_at = now() - interval '1 second' \
         WHERE feature = 'token_hash' AND sequence = 1",
    ))
    .execute(&pool)
    .await
    .expect("expire sequence 1");
    let third = service
        .rotate(Duration::from_secs(3600), rotate_audit)
        .await
        .expect("unrelated rotation to sequence 3");
    assert_eq!(third.signing_sequence, 3);
    assert!(
        row_secret(&pool, 1).await.is_some(),
        "the automatic sweep must not clear referenced API-key material"
    );

    // Retained API-key rows count even after soft revocation, matching the
    // existing admin reference population and its intentional audit retention.
    sqlx::query(sqlx::AssertSqlSafe(
        "UPDATE api_keys SET revoked_at = now() WHERE token_id = $1",
    ))
    .bind(&id)
    .execute(&pool)
    .await
    .expect("soft-revoke reference row");
    assert!(matches!(
        service
            .retire(1, |_| keyring_event(AuditAction::Delete, 1))
            .await,
        Err(RotationError::TokensExist {
            sequence: 1,
            count: 1
        })
    ));
    assert!(
        row_secret(&pool, 1).await.is_some(),
        "forced retire rechecks and preserves the referenced row"
    );

    // Only hard deletion drains this intentionally retained population.
    sqlx::query(sqlx::AssertSqlSafe("DELETE FROM api_keys WHERE token_id = $1"))
        .bind(&id)
        .execute(&pool)
        .await
        .expect("drain API-key reference");
    service
        .retire(1, |_| keyring_event(AuditAction::Delete, 1))
        .await
        .expect("retire after the API-key reference drains");
    assert_eq!(row_secret(&pool, 1).await, None);
}

#[tokio::test]
async fn forced_retire_rechecks_reference_committed_while_waiting_for_lock() {
    let pg = TestPg::start().await.expect("real Postgres");
    let (_db, pool) = migrated_pool(&pg, "rotrecheck").await;
    let root = [3u8; 32];
    PgAuthStore::seed_token_hash_ring(&pool, &root)
        .await
        .expect("seed sequence 1");
    let setup_ring = Arc::new(PgAuthStore::load_token_hash_ring(&pool).expect("load seq 1"));
    let setup = PgAuthStore::new(pool.clone(), setup_ring);
    let user = create_user(&setup, "rotrecheck", Role::Member).await;
    let service = legacy_service(&pool);
    service
        .rotate(Duration::from_secs(3600), rotate_audit)
        .await
        .expect("rotate to sequence 2");

    // This transaction models the final write of a LEGACY replica during a
    // rolling upgrade: it owns the coordination lock but does not have the new
    // sequence-validation code. That mixed-version state is reachable during
    // deployment; new writers are separately required to reject this hash.
    let mut legacy_writer = pool.begin().await.expect("begin legacy writer");
    sqlx::query(sqlx::AssertSqlSafe(
        "SELECT pg_advisory_xact_lock(hashtext('lock token-hash-keyring-rotate')::bigint)",
    ))
    .execute(&mut *legacy_writer)
    .await
    .expect("hold rotation lock");
    let retiring = service.clone();
    let pending = tokio::spawn(async move {
        retiring
            .retire(1, |_| keyring_event(AuditAction::Delete, 1))
            .await
    });

    // Old retire reads zero before this wait; new retire has not read anything
    // yet. Once the lock wait is visible, commit the reference while holding
    // the same lock, then let retirement re-read under the lock.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    loop {
        let waiting = sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(
            "SELECT count(*)::bigint FROM pg_stat_activity
              WHERE datname = current_database() AND pid <> pg_backend_pid()
                AND wait_event_type = 'Lock' AND query LIKE '%pg_advisory_xact_lock%'",
        ))
        .fetch_one(&pool)
        .await
        .expect("read advisory-lock wait");
        if waiting > 0 {
            break;
        }
        assert!(tokio::time::Instant::now() < deadline, "retire never waited");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let (id, secret, _) = tokens::mint("pat").expect("mint legacy credential");
    let hashed = TokenHasher::from_root_key(&root)
        .hash_secret_bytes(&secret)
        .expect("legacy sequence-1 hash");
    sqlx::query(sqlx::AssertSqlSafe(
        "INSERT INTO api_keys (token_id, user_id, hashed_secret, kind, name, expires_at)
         VALUES ($1, $2, $3, 'pat', 'legacy-writer', now() + interval '1 hour')",
    ))
    .bind(id)
    .bind(user.id)
    .bind(hashed)
    .execute(&mut *legacy_writer)
    .await
    .expect("commit reference in lock-owning transaction");
    legacy_writer.commit().await.expect("release rotation lock");

    let outcome = tokio::time::timeout(Duration::from_secs(30), pending)
        .await
        .expect("retire completion")
        .expect("retire task");
    assert!(
        matches!(
            outcome,
            Err(RotationError::TokensExist {
                sequence: 1,
                count: 1
            })
        ),
        "retire must recheck after the lock wait, not use its pre-lock zero"
    );
    assert!(
        row_secret(&pool, 1).await.is_some(),
        "the newly committed reference blocks target clearing"
    );
}

// ---------------------------------------------------------------------------
// At-rest envelope: REAL persisted bytes (spec 35 section 2.4, C1).
// ---------------------------------------------------------------------------

#[tokio::test]
async fn envelope_rows_are_the_persisted_shape_and_retirement_clears_them() {
    let pg = TestPg::start().await.expect("real Postgres");
    let (_db, pool) = migrated_pool(&pg, "rotwrap").await;
    let root = [3u8; 32];
    PgAuthStore::seed_token_hash_ring(&pool, &root)
        .await
        .expect("seed");

    // (1) The boot seed persists the legacy plain-base64url bytes: exactly
    // the derived key, unsealed. This is the shape rotation must retire.
    let seed_key = *ring::first_boot_secret(&root);
    let legacy_text = URL_SAFE_NO_PAD.encode(seed_key);
    assert_eq!(
        row_secret(&pool, 1).await.as_deref(),
        Some(legacy_text.as_str()),
        "seed rows land as plain base64url until a rotation re-wraps them"
    );

    let keyring = Arc::new(libredev_crypto::envelope::Keyring::new(1, root));
    let shared = load_into_shared(&pool, None).await.expect("boot load");
    let service = RotationService::new(pool.clone(), None)
        .with_envelope_keyring(Arc::clone(&keyring))
        .with_shared_ring(Arc::clone(&shared))
        .with_audit(recorder(&pool));

    // (2) One rotation transaction seals the new signing row AND re-wraps
    // every legacy row it saw, atomically.
    let outcome = service
        .rotate(Duration::from_secs(3600), rotate_audit)
        .await
        .expect("rotate with the envelope keyring");
    assert_eq!(outcome.signing_sequence, 2);
    assert_eq!(outcome.rewrapped, vec![1], "the legacy row re-wrapped here");

    let wrapped1 = row_secret(&pool, 1).await.expect("re-wrapped row 1");
    let wrapped2 = row_secret(&pool, 2).await.expect("wrapped row 2");
    for wrapped in [&wrapped1, &wrapped2] {
        let Some(body) = wrapped.strip_prefix("env1.1.") else {
            panic!("persisted secret must be env1.<key_version>.<base64url>, got {wrapped}");
        };
        let sealed = URL_SAFE_NO_PAD
            .decode(body)
            .expect("canonical base64url body");
        // AES-256-GCM envelope layout: format(1) || nonce(12) || ct(32) || tag(16).
        assert_eq!(sealed.len(), 1 + 12 + 32 + 16, "envelope body layout");
        assert_ne!(sealed.len(), 32, "the plaintext key never rides alone");
    }
    assert_ne!(
        wrapped1, legacy_text,
        "the plain seed bytes are gone from the column"
    );

    // And the plain seed bytes never rode the audit trail: no `diff` JSON
    // of any rotation event contains the unsealed key text.
    let leaked: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(
        "SELECT count(*)::bigint FROM audit_logs
         WHERE resource_type = 'encryption_key' AND diff::text LIKE '%' || $1 || '%'",
    ))
    .bind(&legacy_text)
    .fetch_one(&pool)
    .await
    .expect("diff scan");
    assert_eq!(leaked, 0, "audit diffs must never carry key material");

    // (3) The fail-closed dual-format loader authenticates every row under
    // its bound (feature, sequence) identity: sequence 1's re-wrapped row
    // still unlocks to the exact seeded key.
    let reloaded = load_into_shared(&pool, Some(&keyring))
        .await
        .expect("wrapped ring loads under the keyring");
    let ring = reloaded.snapshot();
    assert_eq!(
        ring.entry(FEATURE_TOKEN_HASH, 1).expect("entry 1").secret(),
        &seed_key,
        "re-wrap preserved the key identity the hashed rows verify against"
    );
    assert!(ring.entry(FEATURE_TOKEN_HASH, 2).is_some());

    // (4) A wrapped table without the envelope keyring refuses to load —
    // fail closed, never a guessed or partial ring.
    assert!(load_into_shared(&pool, None).await.is_err());
    let unsealed_service = legacy_service(&pool);
    assert!(matches!(
        unsealed_service.state().await,
        Err(RotationError::Store(_))
    ));

    // (5) Retirement clears `secret` (and with it the embedded key version)
    // together with the schedule; the cleared row leaves the verifying set.
    service
        .retire(1, |_| keyring_event(AuditAction::Delete, 1))
        .await
        .expect("retire the re-wrapped sequence 1");
    assert_eq!(
        row_secret(&pool, 1).await,
        None,
        "secret IS NULL after retirement"
    );
    let after_retire = load_into_shared(&pool, Some(&keyring))
        .await
        .expect("reload after retire");
    assert!(
        after_retire
            .snapshot()
            .entry(FEATURE_TOKEN_HASH, 1)
            .is_none()
    );
    let state = service.state().await.expect("state after retire");
    assert_eq!(state.signing, Some(2));
    assert_eq!(
        state
            .sequences
            .iter()
            .map(|status| (status.sequence, status.state))
            .collect::<Vec<_>>(),
        vec![(2, SequenceState::Active)],
        "cleared material leaves the lifecycle view"
    );

    // (6) A tampered envelope fails AUTHENTICATION, not a parse accident:
    // flip one body character (canonical base64url preserved) and every
    // durable reader — boot loader, state view, rotation planning — refuses
    // the ring. The tamper is never read past, so the rotation cannot even
    // replan against it.
    let mut body: Vec<char> = wrapped2
        .strip_prefix("env1.1.")
        .expect("wrapped 2")
        .chars()
        .collect();
    body[0] = if body[0] == 'A' { 'B' } else { 'A' };
    let tampered: String = body.into_iter().collect();
    set_row_secret(&pool, 2, &format!("env1.1.{tampered}")).await;
    assert!(load_into_shared(&pool, Some(&keyring)).await.is_err());
    assert!(matches!(
        service.state().await,
        Err(RotationError::Store(_))
    ));
    assert!(matches!(
        service
            .rotate(Duration::from_secs(3600), rotate_audit)
            .await,
        Err(RotationError::Store(_))
    ));
    assert_eq!(
        ring_row_count(&pool).await,
        2,
        "the refused rotation wrote nothing"
    );

    // (7) Unknown formats fail closed too: neither non-base64url text nor a
    // canonical-but-wrong-length value is ever best-effort read, and the
    // intact ring comes back once the row is restored.
    set_row_secret(&pool, 2, "not a valid format!!").await;
    assert!(load_into_shared(&pool, Some(&keyring)).await.is_err());
    set_row_secret(&pool, 2, &URL_SAFE_NO_PAD.encode([1u8; 31])).await;
    assert!(load_into_shared(&pool, Some(&keyring)).await.is_err());
    assert!(matches!(
        service.state().await,
        Err(RotationError::Store(_))
    ));
    set_row_secret(&pool, 2, &wrapped2).await;
    let recovered = load_into_shared(&pool, Some(&keyring))
        .await
        .expect("ring recovers when the row is authentic again");
    assert!(recovered.snapshot().entry(FEATURE_TOKEN_HASH, 2).is_some());
    assert_eq!(
        TokenHasher::with_shared_ring(shared).active_sequence(),
        Some(2)
    );
}

// ---------------------------------------------------------------------------
// Transactional atomicity: injected audit/outbox failures (spec 18 §2).
// ---------------------------------------------------------------------------

#[tokio::test]
async fn audit_failure_rolls_back_the_key_mutation_and_retries_plainly() {
    let pg = TestPg::start().await.expect("real Postgres");
    let (_db, pool) = migrated_pool(&pg, "rotauditfail").await;
    PgAuthStore::seed_token_hash_ring(&pool, &[3u8; 32])
        .await
        .expect("seed");

    let shared = load_into_shared(&pool, None).await.expect("boot load");
    let service = RotationService::new(pool.clone(), None)
        .with_audit(recorder(&pool))
        .with_shared_ring(Arc::clone(&shared));

    fail_gate(&pool, "audit_logs", true).await;
    let error = service
        .rotate(Duration::from_secs(3600), rotate_audit)
        .await
        .expect_err("the gated audit insert must fail the rotation");
    assert!(
        matches!(error, RotationError::Audit(_)),
        "audit failures surface as RotationError::Audit, got {error:?}"
    );

    // The key mutation rolled back with its audit row: no new row, no
    // announced schedule, and no live-ring publish.
    assert_eq!(ring_row_count(&pool).await, 1, "no key row landed");
    assert_eq!(
        row_deletes_at(&pool, 1).await,
        None,
        "the aborted transaction announced nothing"
    );
    assert_eq!(
        TokenHasher::with_shared_ring(Arc::clone(&shared)).active_sequence(),
        Some(1),
        "the live ring adopted an aborted rotation"
    );
    let state = service.state().await.expect("state after rollback");
    assert_eq!(state.signing, Some(1));

    // A retry replans from the unchanged durable state: exactly the NEXT
    // sequence, one audit row, one schedule — no double increment and no
    // skipped number from the failed attempt.
    fail_gate(&pool, "audit_logs", false).await;
    let outcome = service
        .rotate(Duration::from_secs(3600), rotate_audit)
        .await
        .expect("retry after restoring audit");
    assert_eq!(
        outcome.signing_sequence, 2,
        "retry lands exactly one increment"
    );
    assert_eq!(outcome.superseded, Some(1));
    assert_eq!(ring_row_count(&pool).await, 2);
    assert!(row_deletes_at(&pool, 1).await.is_some());
    assert_eq!(audit_row_count(&pool).await, 1, "one audit row, once");
    assert_eq!(
        TokenHasher::with_shared_ring(shared).active_sequence(),
        Some(2)
    );
}

#[tokio::test]
async fn outbox_failure_rolls_back_key_audit_and_epoch_publish() {
    // The export-outbox entry rides the SAME transaction as the key row and
    // the audit row. Gating ONLY the outbox proves the last two still roll
    // back together — a committed key change with a lost export entry (or
    // vice versa) is not a state the database can reach.
    let pg = TestPg::start().await.expect("real Postgres");
    let (_db, pool) = migrated_pool(&pg, "rotoutboxfail").await;
    PgAuthStore::seed_token_hash_ring(&pool, &[3u8; 32])
        .await
        .expect("seed");

    let shared = load_into_shared(&pool, None).await.expect("boot load");
    let service = RotationService::new(pool.clone(), None)
        .with_audit(recorder_with_outbox(&pool))
        .with_shared_ring(Arc::clone(&shared));

    fail_gate(&pool, "audit_export_outbox", true).await;
    let error = service
        .rotate(Duration::from_secs(3600), rotate_audit)
        .await
        .expect_err("the gated outbox enqueue must fail the rotation");
    assert!(matches!(error, RotationError::Audit(_)), "got {error:?}");

    // Nothing survived: key row gone, audit row rolled back with it (it had
    // already inserted before the enqueue failed), live view untouched.
    assert_eq!(ring_row_count(&pool).await, 1, "no key row survived");
    assert_eq!(
        audit_row_count(&pool).await,
        0,
        "the audit row rolled back together with the outbox entry"
    );
    assert_eq!(row_deletes_at(&pool, 1).await, None);
    assert_eq!(
        TokenHasher::with_shared_ring(Arc::clone(&shared)).active_sequence(),
        Some(1),
        "an aborted rotation never reaches the consumers' live ring"
    );

    // Restore and retry: exactly one of each artifact, one increment.
    fail_gate(&pool, "audit_export_outbox", false).await;
    let outcome = service
        .rotate(Duration::from_secs(3600), rotate_audit)
        .await
        .expect("retry after restoring the outbox");
    assert_eq!(outcome.signing_sequence, 2);
    assert_eq!(ring_row_count(&pool).await, 2);
    assert_eq!(audit_row_count(&pool).await, 1);
    let queued: i64 = count_rows(&pool, "SELECT count(*)::bigint FROM audit_export_outbox").await;
    assert_eq!(queued, 1, "exactly one export entry for one rotation");
    assert_eq!(
        TokenHasher::with_shared_ring(shared).active_sequence(),
        Some(2)
    );
}

// ---------------------------------------------------------------------------
// Live-ring propagation across two independent app states (spec 35 P5).
// ---------------------------------------------------------------------------

#[tokio::test]
async fn two_app_states_adopt_rotation_and_retirement_without_reconstruction() {
    // Two INDEPENDENT server assemblies (own AppState, own pool, own
    // AuthService, own ring handle — the shape of two replicas) on one
    // database. Rotation and retirement issued on either side must reach
    // the other through the commit-bound `pg_notify` epoch plus the
    // reconnect/backstop listener, with NO service, store, OAuth2, or
    // provisioner hasher reconstructed anywhere.
    let pg = TestPg::start().await.expect("real Postgres");
    let (db, pool_a) = migrated_pool(&pg, "rotha").await;
    let pool_b = db.pool().await.expect("replica B pool");
    PgAuthStore::seed_token_hash_ring(&pool_a, &[3u8; 32])
        .await
        .expect("seed");

    // -- replica B: boot-shaped assembly -----------------------------------
    // Full durable ring into a shared view, a live-ring AuthService reading
    // through it, and the epoch listener with a tight backstop.
    let shared_b = load_into_shared(&pool_b, None).await.expect("B boot load");
    let config = libredev_config::Deployment::default();
    let auth_b = AuthService::with_hashers(
        Arc::new(InMemoryAuthStore::new()) as Arc<dyn AuthStore>,
        &config,
        PasswordHasher::new(Argon2Params::test_default()),
        TokenHasher::with_shared_ring(Arc::clone(&shared_b)),
    );
    let mut state_b = AppState::with_options(
        config.clone(),
        ServerOptions::default(),
        Some(pool_b.clone()),
        Arc::new(NoopRegistry),
    )
    .with_token_ring(Arc::clone(&shared_b));
    state_b.auth = auth_b;

    // The exact clone shapes the consumers hold: OAuth2Provider::new clones
    // `auth.tokens()` (oauth2/service.rs), and the provisioner host keeps
    // an `Arc<TokenHasher>` (provisionerd_host/keys_auth::ScopedKeyAuth).
    // Neither is rebuilt below.
    let oauth_hasher = state_b.auth.tokens().clone();
    let provisioner_hasher: Arc<TokenHasher> = Arc::new(state_b.auth.tokens().clone());

    let _listener_b = spawn_ring_listener(
        pool_b.clone(),
        None,
        Arc::clone(&shared_b),
        Duration::from_millis(100),
    )
    .await
    .expect("B ring listener boots");
    assert!(Arc::ptr_eq(
        state_b.token_ring.as_ref().expect("installed"),
        &shared_b
    ));

    // -- replica A: the rotator ---------------------------------------------
    let shared_a = load_into_shared(&pool_a, None).await.expect("A boot load");
    let state_a = AppState::with_options(
        config,
        ServerOptions::default(),
        Some(pool_a.clone()),
        Arc::new(NoopRegistry),
    )
    .with_token_ring(Arc::clone(&shared_a));
    let _listener_a = spawn_ring_listener(
        pool_a.clone(),
        None,
        Arc::clone(&shared_a),
        Duration::from_millis(100),
    )
    .await
    .expect("A ring listener boots");
    // Same construction the rotation handlers run (state pool + state audit
    // recorder + state live ring), built independently for A.
    let service_a = RotationService::new(pool_a.clone(), None)
        .with_audit(Arc::clone(&state_a.audit))
        .with_shared_ring(Arc::clone(&shared_a));

    assert_eq!(state_b.auth.tokens().active_sequence(), Some(1));
    let (_id, secret, _) = tokens::mint("pat").expect("mint");
    let stored_under_one = state_b.auth.tokens().hash_secret(&secret).expect("hash");
    assert!(stored_under_one.starts_with("v1:00000001:"));

    // Rotation on A: B's AuthService (and every clone reading through the
    // same handle) adopts sequence 2 — no reconstruction anywhere.
    service_a
        .rotate(Duration::from_secs(3600), rotate_audit)
        .await
        .expect("rotate on replica A");
    wait_until("B adopts the rotation", || {
        state_b.auth.tokens().active_sequence() == Some(2)
    })
    .await;
    assert_eq!(
        oauth_hasher.active_sequence(),
        Some(2),
        "OAuth2 clone adopted"
    );
    assert_eq!(
        provisioner_hasher.active_sequence(),
        Some(2),
        "provisioner Arc adopted"
    );
    // The retiring window still verifies the old hash through B's hasher,
    // and fresh hashes mint under the new sequence.
    assert!(state_b.auth.tokens().verify(&secret, &stored_under_one));
    let (_id2, secret2, _) = tokens::mint("pat").expect("mint");
    let stored_under_two = oauth_hasher.hash_secret(&secret2).expect("hash");
    assert!(stored_under_two.starts_with("v1:00000002:"));

    // Rotation back the other way: B's handler-shaped service mutates, and
    // A's view adopts — propagation is symmetric, still zero rebuilds.
    let service_b = RotationService::new(pool_b.clone(), None)
        .with_audit(Arc::clone(&state_b.audit))
        .with_shared_ring(Arc::clone(&shared_b));
    service_b
        .rotate(Duration::from_secs(3600), rotate_audit)
        .await
        .expect("rotate on replica B");
    wait_until("A adopts the rotation", || {
        shared_a
            .snapshot()
            .active_entry(FEATURE_TOKEN_HASH, std::time::SystemTime::now())
            .is_some_and(|entry| entry.sequence() == 3)
    })
    .await;

    // Retirement on A: B's hasher refuses the sequence-1 hash, and the
    // sequence-2 hash keeps verifying. Same AuthService, same clones.
    service_a
        .retire(1, |_| keyring_event(AuditAction::Delete, 1))
        .await
        .expect("retire sequence 1 on replica A");
    wait_until("B adopts the retirement", || {
        !state_b.auth.tokens().verify(&secret, &stored_under_one)
    })
    .await;
    assert!(state_b.auth.tokens().verify(&secret2, &stored_under_two));
    assert!(oauth_hasher.verify(&secret2, &stored_under_two));
    assert!(provisioner_hasher.verify(&secret2, &stored_under_two));
    assert_eq!(state_b.auth.tokens().active_sequence(), Some(3));
    // B's own state view is still the untouched instance:
    assert_eq!(
        state_b.token_ring.as_ref().map(Arc::as_ptr),
        Some(Arc::as_ptr(&shared_b))
    );
}

// ---------------------------------------------------------------------------
// Admin HTTP surface (axum oneshot; InMemoryAuthStore keeps the auth
// identity layer, Postgres keeps the keyring and the audit trail).
// ---------------------------------------------------------------------------

#[tokio::test]
async fn rotation_admin_endpoints_owner_member_and_audit() {
    use axum::Router;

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

    // The retire cleared the sequence-1 material at rest (the column, not
    // a comment about it).
    assert_eq!(row_secret(&pool, 1).await, None);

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
