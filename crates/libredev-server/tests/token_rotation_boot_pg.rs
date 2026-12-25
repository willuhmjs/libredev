//! Token-rotation BOOT-compatibility gate (spec 35 sections 2.4 / 3 / 6 P5,
//! `reports/token-rotation-boot-compatibility.md`).
//!
//! The rotation lane persists `env1.` envelope rows; this gate pins that
//! the BOOT path reads them. It drives the REAL `boot::assemble` pipeline
//! against real Postgres — seed, dual-format fail-closed ring load, the
//! shared-ring installation order, the `AppState` ring/keyring slots, and
//! the commit-bound epoch listener boot spawns — plus the raw lane surface
//! (`rotation::load_into_shared`, `rotation::spawn_ring_listener`) for the
//! listener reconnect/backstop cases. Coverage map:
//!
//! - `boot_seeds_legacy_rows_and_installs_the_shared_ring` — first boot
//!   persists the legacy plain-base64url seed row, installs the live ring
//!   and envelope keyring slots, `AuthService` reads through the ONE
//!   shared handle, and the middleware downcast path lands on the metered
//!   store's inner `PgAuthStore`;
//! - `boot_after_envelope_rotation_boots_and_verifies` — THE hazard: after
//!   an admin-shaped rotation rewrites the rows to `env1.`, a SECOND full
//!   `boot::assemble` must succeed (it failed on base64url-only decoding
//!   before this lane), adopt the rotated signing sequence, verify both the
//!   pre-rotation and post-rotation token rows through its durable store,
//!   and adopt a further rotation through its boot-spawned listener;
//! - `boot_loads_a_mixed_legacy_and_envelope_ring` — one legacy row beside
//!   one `env1.` row loads as one complete ring, both keys verify;
//! - `boot_after_retirement_skips_cleared_rows_and_refuses_retired_hashes`
//!   — `secret IS NULL` rows stay out of the ring across a fresh boot
//!   (re-seed cannot resurrect them), retired sequences stop verifying,
//!   the live sequence keeps verifying;
//! - `boot_refuses_unknown_row_formats_fail_closed` — garbage, padded
//!   (non-canonical) base64url, and canonical-but-wrong-length rows each
//!   ABORT boot with `BootError::AuthStore` (never a partial ring), and
//!   boot recovers once the row is authentic again;
//! - `ring_listener_adopts_across_notify_reconnect_and_backstop` — notify
//!   fast path, resync on listener (re)start after a missed notification,
//!   and the epoch backstop adopting a durable schedule change that
//!   produced no notification at all;
//! - `two_booted_app_states_share_one_database_and_converge` — two REAL
//!   assemblies (own pools, own `AppState`, one database): rotation on one
//!   is adopted by the other's `AuthService`, OAuth2-style clone, and
//!   provisioner-style `Arc<TokenHasher>` with zero reconstruction, and
//!   each replica's durable store verifies the other's rows.
//!
//! Runtime-composed test SQL is wrapped in `sqlx::AssertSqlSafe` per repo
//! rules. This gate was WRITTEN but NOT EXECUTED in its authoring session
//! (write-only lane): run `cargo test -p libredev-server --test
//! token_rotation_boot_pg` (real Postgres required, same as the sibling
//! gates) in the validation workflow.

use std::{sync::Arc, time::Duration};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use libredev_config::{Deployment, SecretKey, SecretString};
use libredev_crypto::{
    envelope::{Context, Keyring, Purpose},
    ring::{FEATURE_TOKEN_HASH, KeyEntry, KeyRing, SequenceState, first_boot_secret},
};
use libredev_db::{FreshDb, MigrateDirection, TestPg, bundled_migrations, migrate};
use uuid::Uuid;

use libredev_server::{
    AppState,
    audit::{AuditAction, AuditEvent, AuditRecorder, AuditResource, AuditResourceType, SqlAuditStore},
    authn::{
        AuthStore,
        pg_store::PgAuthStore,
        rotation::{self, RotationService, load_into_shared, spawn_ring_listener},
        store::{Amr, AuthMethod, NewToken, Role, TokenKind},
        tokens::{self, TokenHasher},
    },
    boot,
};

// ---------------------------------------------------------------------------
// Harness: real Postgres, fresh migrated database, boot-shaped assemblies.
// ---------------------------------------------------------------------------

/// The root key `deployment()` configures: `"ab"` x 32 parses to this byte
/// string, so helpers can use the raw array directly.
fn root_key() -> [u8; 32] {
    [0xab; 32]
}

/// The minimal durable deployment a boot gate needs: root key + database
/// URL (spec 19: assemble validates that the URL exists).
fn deployment(db: &FreshDb) -> Deployment {
    let mut deployment = Deployment {
        secret_key: Some(SecretKey::parse(&"ab".repeat(32)).expect("root key")),
        ..Deployment::default()
    };
    deployment.postgres.url = Some(SecretString::new(db.url.clone()));
    deployment
}

async fn migrated_pool(pg: &TestPg, tag: &str) -> (FreshDb, sqlx::PgPool) {
    let db = pg.fresh_db(tag).await.expect("fresh database");
    let pool = db.pool().await.expect("pool for fresh database");
    let migrations = bundled_migrations().expect("bundled migrations");
    migrate(&pool, &migrations, MigrateDirection::Up)
        .await
        .expect("apply bundled migrations");
    (db, pool)
}

/// A booted assembly holds dedicated LISTEN connections (realtime hub,
/// role-cache, app-key and dial-key epoch listeners, and now the token-hash
/// keyring listener) for its whole lifetime, so boot gates build their own
/// generously sized pool exactly like `tests/boot_assembly.rs`.
async fn boot_pool(db: &FreshDb) -> sqlx::PgPool {
    sqlx::postgres::PgPoolOptions::new()
        .max_connections(24)
        .connect(&db.url)
        .await
        .expect("boot-sized pool")
}

/// The exact service composition `handlers::service_for` builds from the
/// state slots boot installs: durable pool + state audit recorder + envelope
/// keyring + live ring. Driving through it proves the slots are the real
/// thing, not decoration.
fn rotation_service_for(state: &AppState) -> RotationService {
    RotationService::new(
        state.db.clone().expect("booted state carries the pool"),
        None,
    )
    .with_audit(Arc::clone(&state.audit))
    .with_envelope_keyring(Arc::clone(
        state
            .rotation_keyring
            .as_ref()
            .expect("boot installs the envelope keyring"),
    ))
    .with_shared_ring(Arc::clone(
        state
            .token_ring
            .as_ref()
            .expect("boot installs the live token ring"),
    ))
}

fn keyring_event(action: AuditAction, sequence: u32) -> AuditEvent {
    AuditEvent::background(
        action,
        AuditResource::new(
            AuditResourceType::from("encryption_key"),
            format!("token_hash/{sequence}"),
        ),
    )
}

/// Rotate audit-event builder mirroring the production handler.
fn rotate_audit(context: &rotation::RotateAuditContext<'_>) -> AuditEvent {
    keyring_event(AuditAction::Create, context.signing_sequence)
}

/// Retire audit-event builder mirroring the production handler.
fn retire_audit(sequence: u32) -> AuditEvent {
    keyring_event(AuditAction::Delete, sequence)
}

/// Plain recorder (audit rows, no export outbox) for pooled assemblies
/// without an `AppState`.
fn recorder(pool: &sqlx::PgPool) -> AuditRecorder {
    AuditRecorder::new(Arc::new(SqlAuditStore::new(pool.clone()))).without_exporters()
}

fn new_token(user_id: Uuid, hashed_secret: String) -> NewToken {
    NewToken {
        user_id,
        kind: TokenKind::Pat,
        hashed_secret,
        scopes: vec!["libredev:all".to_owned()],
        name: "pat-boot-compat".to_owned(),
        lifetime_secs: 3600,
        absolute_lifetime_secs: None,
        auth_method: AuthMethod::Password,
        amr: Amr::PWD,
        pending_mfa: false,
        csrf_token: None,
    }
}

/// Create a user and a PAT row hashed under `state`'s current live sequence.
/// Returns `(token_id, secret)`.
async fn mint_state_token(state: &AppState, tag: &str) -> (String, String) {
    let store = state.auth.store();
    let user = store
        .create_user(&format!("{tag}@example.com"), tag, "phc:stored", Role::Member)
        .await
        .expect("create user");
    let (id, secret, _full) = tokens::mint("pat").expect("mint");
    let hashed = state.auth.tokens().hash_secret(&secret).expect("hash");
    store
        .create_token(&id, new_token(user.id, hashed))
        .await
        .expect("create token row");
    (id, secret)
}

/// Attempt a PAT row under an EXACT hash text (built by a caller-held
/// hasher, e.g. a retired sequence's frozen ring). Durable coordination must
/// reject a stale sequence rather than fabricating a row with cleared material.
async fn try_insert_token_row(
    state: &AppState,
    tag: &str,
    hashed_secret: &str,
) -> Result<String, libredev_server::authn::store::StoreError> {
    let store = state.auth.store();
    let user = store
        .create_user(&format!("{tag}@example.com"), tag, "phc:stored", Role::Member)
        .await
        .expect("create user");
    let (id, _secret, _full) = tokens::mint("pat").expect("mint");
    store
        .create_token(&id, new_token(user.id, hashed_secret.to_owned()))
        .await?;
    Ok(id)
}

/// The middleware's verification path (`require_session` downcasts the
/// store handle to the concrete durable store and calls
/// `verify_token_secret`, sliding re-hash included). The metered handle's
/// `as_any` forwarding is what makes this downcast land.
async fn verify_through_durable_store(state: &AppState, token_id: &str, secret: &str) -> bool {
    let record = state
        .auth
        .store()
        .find_token_by_id(token_id)
        .await
        .expect("find")
        .expect("row");
    let durable = state
        .auth
        .store()
        .as_any()
        .downcast_ref::<PgAuthStore>()
        .expect(
            "the metered store handle must forward as_any to its PgAuthStore \
             so middleware re-hash verification keeps landing",
        );
    durable.verify_token_secret(&record, secret).await
}

/// The EXACT persisted `encryption_keys.secret` text (`None` = cleared).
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
    .expect("update row secret");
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
// First boot: legacy seed row, shared-ring installation, durable downcast.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn boot_seeds_legacy_rows_and_installs_the_shared_ring() {
    let pg = TestPg::start().await.expect("real Postgres");
    let (db, _bootstrap) = migrated_pool(&pg, "bootring_first").await;
    let mut assembly = boot::assemble(deployment(&db), boot_pool(&db).await)
        .await
        .expect("a fresh durable deployment boots");
    let state = assembly.state.clone();
    let pool = state.db.clone().expect("booted state carries the pool");

    // The first-boot seed persists the legacy plain-base64url bytes
    // (unchanged seed format; rotation re-wraps it, boot reads both).
    let legacy_text = URL_SAFE_NO_PAD.encode(*first_boot_secret(&root_key()));
    assert_eq!(
        row_secret(&pool, 1).await.as_deref(),
        Some(legacy_text.as_str()),
        "the seed row still lands as plain base64url"
    );

    // The boot handoff slots are installed and point at ONE handle:
    // `AuthService` (and every clone of its hasher — the OAuth2 and
    // provisioner consumer shapes) reads through the boot-loaded ring.
    let installed = state
        .token_ring
        .as_ref()
        .expect("boot installs the live token ring");
    assert!(
        Arc::ptr_eq(installed, &state.auth.tokens().shared_ring()),
        "AuthService must read through the boot-loaded shared ring"
    );
    assert!(
        state.rotation_keyring.is_some(),
        "boot installs the envelope keyring so admin rotations write env1. rows"
    );
    assert_eq!(state.auth.tokens().active_sequence(), Some(1));

    // A first-boot token verifies through the middleware's downcast path
    // (the metered handle forwards `as_any` to the durable store).
    let (id, secret) = mint_state_token(&state, "bootring_user").await;
    assert!(verify_through_durable_store(&state, &id, &secret).await);

    assembly.abort_sweepers();
    drop(db);
}

// ---------------------------------------------------------------------------
// THE hazard: boot after an envelope rotation.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn boot_after_envelope_rotation_boots_and_verifies() {
    let pg = TestPg::start().await.expect("real Postgres");
    let (db, _bootstrap) = migrated_pool(&pg, "bootring_env").await;
    let mut assembly_a = boot::assemble(deployment(&db), boot_pool(&db).await)
        .await
        .expect("first boot");
    let state_a = assembly_a.state.clone();

    // A real token row under sequence 1 (legacy seed) before any rotation,
    // and the hash its row carries (minted under boot's live ring).
    let (old_id, old_secret) = mint_state_token(&state_a, "bootring_old").await;
    let old_hash = state_a
        .auth
        .store()
        .find_token_by_id(&old_id)
        .await
        .expect("find")
        .expect("row")
        .hashed_secret;

    // Admin-shaped rotation through the state slots: writes an `env1.` row
    // for sequence 2 and re-wraps the legacy row 1 in the same transaction.
    let outcome = rotation_service_for(&state_a)
        .rotate(Duration::from_secs(3600), rotate_audit)
        .await
        .expect("rotate through the booted slots");
    assert_eq!(outcome.signing_sequence, 2);
    assert_eq!(outcome.rewrapped, vec![1], "the boot keyring forces re-wrap");
    let pool_a = state_a.db.clone().expect("pool");
    for sequence in [1, 2] {
        let persisted = row_secret(&pool_a, sequence).await.expect("material");
        assert!(
            persisted.starts_with("env1.1."),
            "row {sequence} persisted as env1.<key_version>.<base64url>, got {persisted}"
        );
    }

    // The rotation re-wrapped `encryption_keys`, never `api_keys`: the old
    // row still carries its original hash and still verifies (retiring,
    // not expired — spec 35 section 3.3).
    assert!(
        state_a.auth.tokens().verify(&old_secret, &old_hash),
        "superseded-but-live rows keep verifying between boots"
    );

    // A fresh hash rides the new sequence.
    let (new_id, new_secret) = mint_state_token(&state_a, "bootring_new").await;

    // THE GATE: a SECOND boot on the envelope-row database must succeed.
    // Before the boot-compatibility lane, `PgAuthStore::connect_durable` →
    // `load_token_hash_ring` decoded base64url only and this boot failed.
    let mut assembly_b = boot::assemble(deployment(&db), boot_pool(&db).await)
        .await
        .expect("boot must load `env1.` rows (token-rotation-boot-compatibility)");
    let state_b = assembly_b.state.clone();
    assert_eq!(
        state_b.auth.tokens().active_sequence(),
        Some(2),
        "the second boot adopts the rotated signing sequence from the ring load"
    );

    // Both token rows verify through B's durable store: sequence 1's
    // envelope row unlocked to exactly the seed key the old hash carries,
    // and sequence 2 verifies the fresh hash.
    assert!(
        verify_through_durable_store(&state_b, &old_id, &old_secret).await,
        "pre-rotation rows verify on the next boot through env1. decoding"
    );
    assert!(verify_through_durable_store(&state_b, &new_id, &new_secret).await);

    // And B's boot-spawned listener adopts a THIRD rotation issued on A
    // without any reconstruction on B.
    rotation_service_for(&state_a)
        .rotate(Duration::from_secs(3600), rotate_audit)
        .await
        .expect("second rotate");
    let b = state_b.clone();
    wait_until("the second boot's listener adopts the next rotation", || {
        b.auth.tokens().active_sequence() == Some(3)
    })
    .await;

    assembly_a.abort_sweepers();
    assembly_b.abort_sweepers();
    drop(db);
}

// ---------------------------------------------------------------------------
// Dual-format load: one legacy row, one envelope row.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn boot_loads_a_mixed_legacy_and_envelope_ring() {
    let pg = TestPg::start().await.expect("real Postgres");
    let (db, pool) = migrated_pool(&pg, "bootring_mixed").await;
    let root = root_key();
    PgAuthStore::seed_token_hash_ring(&pool, &root)
        .await
        .expect("legacy seed row 1");

    // A hand-wrapped `env1.` row for sequence 2 under the exact bound
    // (feature, sequence) identity the lane's loader authenticates against
    // (`store::row_context`: table `encryption_keys`, row id
    // `token_hash/<sequence>`, purpose `TokenHashKey`).
    let key_two = [0x5au8; 32];
    let keyring = Keyring::new(1, root);
    let envelope = keyring
        .encrypt(
            Context::new("encryption_keys", "token_hash/2", Purpose::TokenHashKey),
            key_two,
        )
        .expect("wrap");
    let (key_version, ciphertext) = envelope.into_parts();
    let wrapped = format!("env1.{key_version}.{}", URL_SAFE_NO_PAD.encode(&ciphertext));
    sqlx::query(sqlx::AssertSqlSafe(
        "INSERT INTO encryption_keys (feature, sequence, secret, starts_at) \
         VALUES ('token_hash', 2, $1, now())",
    ))
    .bind(&wrapped)
    .execute(&pool)
    .await
    .expect("insert wrapped row 2");

    let mut assembly = boot::assemble(deployment(&db), boot_pool(&db).await)
        .await
        .expect("a mixed legacy/env1. ring boots");
    let state = assembly.state.clone();
    let ring = state
        .token_ring
        .as_ref()
        .expect("boot installs the live token ring")
        .snapshot();
    assert_eq!(
        ring.entry(FEATURE_TOKEN_HASH, 1).expect("entry 1").secret(),
        first_boot_secret(&root),
        "the legacy row decoded to the seed key"
    );
    assert_eq!(
        ring.entry(FEATURE_TOKEN_HASH, 2).expect("entry 2").secret(),
        &key_two,
        "the env1. row authenticated to its wrapped key"
    );
    assert_eq!(state.auth.tokens().active_sequence(), Some(2));

    // A hash minted under sequence 1 alone (frozen hasher, the shape of an
    // old row) still verifies through the booted live ring, and the fresh
    // hash verifies too — while a sequence-1-only view cannot even see the
    // fresh hash's sequence, pinning that the fresh row really moved.
    let (_id, secret, _full) = tokens::mint("pat").expect("mint");
    let seq_one_only = TokenHasher::with_ring(
        KeyRing::new([KeyEntry::new(
            FEATURE_TOKEN_HASH,
            1,
            *first_boot_secret(&root),
        )])
        .expect("single-entry ring"),
    );
    let legacy_hash = seq_one_only.hash_secret(&secret).expect("hash under sequence 1");
    assert!(state.auth.tokens().verify(&secret, &legacy_hash));
    let fresh_hash = state.auth.tokens().hash_secret(&secret).expect("hash");
    assert!(state.auth.tokens().verify(&secret, &fresh_hash));
    assert!(
        !seq_one_only.verify(&secret, &fresh_hash),
        "the fresh hash must not verify against a sequence-1-only ring"
    );

    assembly.abort_sweepers();
    drop(db);
}

// ---------------------------------------------------------------------------
// Retirement: cleared rows skip the load, retired hashes refuse.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn boot_after_retirement_skips_cleared_rows_and_refuses_retired_hashes() {
    let pg = TestPg::start().await.expect("real Postgres");
    let (db, _bootstrap) = migrated_pool(&pg, "bootring_retire").await;
    let mut assembly_a = boot::assemble(deployment(&db), boot_pool(&db).await)
        .await
        .expect("first boot");
    let state_a = assembly_a.state.clone();

    // Rotate (sequence 1 superseded), then retire it: no api_keys row
    // carries sequence 1, so retirement lands immediately and clears the
    // material (`secret IS NULL`).
    rotation_service_for(&state_a)
        .rotate(Duration::from_secs(3600), rotate_audit)
        .await
        .expect("rotate");
    rotation_service_for(&state_a)
        .retire(1, retire_audit)
        .await
        .expect("retire sequence 1");
    let pool_a = state_a.db.clone().expect("pool");
    assert_eq!(
        row_secret(&pool_a, 1).await,
        None,
        "retirement erased the material a fresh boot must skip"
    );

    // A fresh boot on the cleared-row database succeeds, skipping the row.
    // `seed_token_hash_ring` is `INSERT ... ON CONFLICT DO NOTHING`, so the
    // re-seed cannot resurrect the cleared sequence 1.
    let mut assembly_b = boot::assemble(deployment(&db), boot_pool(&db).await)
        .await
        .expect("boot skips cleared rows");
    let state_b = assembly_b.state.clone();
    let ring = state_b
        .token_ring
        .as_ref()
        .expect("boot installs the live token ring")
        .snapshot();
    assert!(
        ring.entry(FEATURE_TOKEN_HASH, 1).is_none(),
        "cleared material never re-enters the ring"
    );
    assert!(ring.entry(FEATURE_TOKEN_HASH, 2).is_some());

    // A delayed mint under retired sequence 1 is rejected rather than
    // fabricating a live row with cleared material; a fresh sequence-2 mint
    // verifies through the durable store, i.e. the middleware path.
    let retired_hash = TokenHasher::with_ring(
        KeyRing::new([KeyEntry::new(
            FEATURE_TOKEN_HASH,
            1,
            *first_boot_secret(&root_key()),
        )])
        .expect("single-entry ring"),
    )
    .hash_secret("retired-secret")
    .expect("hash under the retired sequence");
    let retired = try_insert_token_row(&state_b, "bootring_retired", &retired_hash).await;
    assert!(
        matches!(
            retired,
            Err(libredev_server::authn::store::StoreError::Conflict(_))
        ),
        "a retired sequence cannot accept a newly minted row on the next boot"
    );
    let (live_id, live_secret) = mint_state_token(&state_b, "bootring_live").await;
    assert!(verify_through_durable_store(&state_b, &live_id, &live_secret).await);

    assembly_a.abort_sweepers();
    assembly_b.abort_sweepers();
    drop(db);
}

// ---------------------------------------------------------------------------
// Fail closed: unknown row formats abort boot.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn boot_refuses_unknown_row_formats_fail_closed() {
    let pg = TestPg::start().await.expect("real Postgres");
    let (db, pool) = migrated_pool(&pg, "bootring_failclosed").await;
    let mut assembly = boot::assemble(deployment(&db), boot_pool(&db).await)
        .await
        .expect("first boot");
    let intact = row_secret(&pool, 1).await.expect("seed row");

    // Garbage, padded (non-canonical) base64url, and canonical-but-wrong
    // length each abort the boot ring load — never a partial ring, never a
    // best-effort read past a row whose shape cannot be proven.
    for tamper in [
        "not a valid format!!".to_owned(),
        format!("{intact}="),
        URL_SAFE_NO_PAD.encode([1u8; 31]),
    ] {
        set_row_secret(&pool, 1, &tamper).await;
        let error = boot::assemble(deployment(&db), boot_pool(&db).await)
            .await
            .expect_err("an unknown row format must refuse boot (fail closed)");
        assert!(
            matches!(error, boot::BootError::AuthStore(_)),
            "unknown formats surface as the durable-store boot error, got {error:?}"
        );
    }

    // The intact ring returns once the row is authentic again.
    set_row_secret(&pool, 1, &intact).await;
    let mut recovered = boot::assemble(deployment(&db), boot_pool(&db).await)
        .await
        .expect("boot recovers when the row is authentic");
    assert_eq!(recovered.state.auth.tokens().active_sequence(), Some(1));

    assembly.abort_sweepers();
    recovered.abort_sweepers();
    drop(db);
}

// ---------------------------------------------------------------------------
// Listener: notify fast path, missed-notify resync, epoch backstop.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn ring_listener_adopts_across_notify_reconnect_and_backstop() {
    let pg = TestPg::start().await.expect("real Postgres");
    let (_db, pool) = migrated_pool(&pg, "bootring_listener").await;
    let root = root_key();
    PgAuthStore::seed_token_hash_ring(&pool, &root)
        .await
        .expect("seed");
    let keyring = Arc::new(Keyring::new(1, root));
    let shared = load_into_shared(&pool, Some(&keyring))
        .await
        .expect("boot-shaped load");
    let hasher = TokenHasher::with_shared_ring(Arc::clone(&shared));
    // No envelope keyring on the service: rows keep the legacy write format
    // (the no-root-key escape hatch) while the listener loads WITH a
    // keyring — mixed readers on one table, as during a rolling upgrade.
    let service = RotationService::new(pool.clone(), None)
        .with_audit(recorder(&pool))
        .with_shared_ring(Arc::clone(&shared));

    // (1) Notify fast path: rotate while the listener is up.
    let listener = spawn_ring_listener(
        pool.clone(),
        Some(Arc::clone(&keyring)),
        Arc::clone(&shared),
        Duration::from_millis(100),
    )
    .await
    .expect("listener boots");
    service
        .rotate(Duration::from_secs(3600), rotate_audit)
        .await
        .expect("rotate to 2");
    wait_until("notify adoption", || hasher.active_sequence() == Some(2)).await;
    listener.abort();

    // (2) Missed notify: the listener is down across a rotation, and a
    // replica handle loaded BEFORE the rotation does not see it. The
    // reconnect path — `spawn_ring_listener`'s awaited initial refresh,
    // the same resync the loop runs on every (re)connect — must catch up
    // without any notification ever reaching this handle.
    let shared_lag = load_into_shared(&pool, Some(&keyring))
        .await
        .expect("lagging replica handle (loaded at sequence 2)");
    let lag = TokenHasher::with_shared_ring(Arc::clone(&shared_lag));
    assert_eq!(lag.active_sequence(), Some(2));
    service
        .rotate(Duration::from_secs(3600), rotate_audit)
        .await
        .expect("rotate to 3 while no listener watches shared_lag");
    assert_eq!(
        lag.active_sequence(),
        Some(2),
        "nothing notified this handle — it is provably stale"
    );
    let listener = spawn_ring_listener(
        pool.clone(),
        Some(Arc::clone(&keyring)),
        Arc::clone(&shared_lag),
        Duration::from_millis(100),
    )
    .await
    .expect("reconnected listener boots");
    assert_eq!(
        lag.active_sequence(),
        Some(3),
        "the connect resync adopted the missed rotation"
    );

    // (3) Backstop: a durable schedule change with NO notification at all —
    // a direct UPDATE bypasses the rotation transaction's `publish_epoch`,
    // so only the periodic epoch re-read can converge the view.
    let before = lag.snapshot().list_with_state(FEATURE_TOKEN_HASH, std::time::SystemTime::now())
        .into_iter()
        .find(|status| status.sequence == 1)
        .and_then(|status| status.deletes_at)
        .expect("sequence 1 carries a schedule after the rotations");
    sqlx::query(sqlx::AssertSqlSafe(
        "UPDATE encryption_keys SET deletes_at = now() + interval '72 hours' \
         WHERE feature = 'token_hash' AND sequence = 1",
    ))
    .execute(&pool)
    .await
    .expect("silent schedule update");
    let horizon = std::time::SystemTime::now() + Duration::from_secs(71 * 3600);
    wait_until("backstop adoption of an un-notified schedule", || {
        lag.snapshot()
            .list_with_state(FEATURE_TOKEN_HASH, std::time::SystemTime::now())
            .iter()
            .find(|status| status.sequence == 1)
            .and_then(|status| status.deletes_at)
            .is_some_and(|deletes_at| deletes_at > before && deletes_at > horizon)
    })
    .await;

    // The live view stays coherent through all of it: sequence 3 signs.
    assert_eq!(lag.active_sequence(), Some(3));
    assert!(
        lag.snapshot()
            .list_with_state(FEATURE_TOKEN_HASH, std::time::SystemTime::now())
            .iter()
            .any(|status| status.sequence == 3 && status.state == SequenceState::Active),
        "the signing sequence is Active in the adopted view"
    );
    listener.abort();
    drop(pg);
}

// ---------------------------------------------------------------------------
// Two REAL booted assemblies on one database.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn two_booted_app_states_share_one_database_and_converge() {
    let pg = TestPg::start().await.expect("real Postgres");
    let (db, _bootstrap) = migrated_pool(&pg, "bootring_two").await;
    let mut assembly_a = boot::assemble(deployment(&db), boot_pool(&db).await)
        .await
        .expect("replica A boots");
    let mut assembly_b = boot::assemble(deployment(&db), boot_pool(&db).await)
        .await
        .expect("replica B boots");
    let state_a = assembly_a.state.clone();
    let state_b = assembly_b.state.clone();
    assert_ne!(
        state_a.token_ring.as_ref().map(Arc::as_ptr),
        state_b.token_ring.as_ref().map(Arc::as_ptr),
        "independent assemblies own independent handles"
    );
    assert_eq!(state_a.auth.tokens().active_sequence(), Some(1));
    assert_eq!(state_b.auth.tokens().active_sequence(), Some(1));

    // Consumer shapes captured on B BEFORE any rotation: the OAuth2-style
    // clone (`auth.tokens().clone()`) and the provisioner-style
    // `Arc<TokenHasher>`. Neither is ever rebuilt below.
    let oauth_hasher = state_b.auth.tokens().clone();
    let provisioner_hasher: Arc<TokenHasher> = Arc::new(state_b.auth.tokens().clone());

    // Rotate on A through A's booted slots (envelope rows, commit-bound
    // notify); B converges via the listener boot spawned, with zero
    // reconstruction.
    rotation_service_for(&state_a)
        .rotate(Duration::from_secs(3600), rotate_audit)
        .await
        .expect("rotate on A");
    wait_until("B adopts A's rotation", || {
        state_b.auth.tokens().active_sequence() == Some(2)
    })
    .await;
    assert_eq!(oauth_hasher.active_sequence(), Some(2), "OAuth2 clone adopted");
    assert_eq!(
        provisioner_hasher.active_sequence(),
        Some(2),
        "provisioner Arc adopted"
    );

    // One database means one shared truth: rows minted on either side
    // verify through BOTH replicas' durable stores.
    let (id_b, secret_b) = mint_state_token(&state_b, "bootring_two_b").await;
    let (id_a, secret_a) = mint_state_token(&state_a, "bootring_two_a").await;
    assert!(verify_through_durable_store(&state_b, &id_b, &secret_b).await);
    assert!(verify_through_durable_store(&state_a, &id_b, &secret_b).await);
    assert!(verify_through_durable_store(&state_a, &id_a, &secret_a).await);
    assert!(verify_through_durable_store(&state_b, &id_a, &secret_a).await);

    // And the cross-replica propagation is not one-directional: a second
    // rotation issued on B reaches A through A's boot-spawned listener.
    rotation_service_for(&state_b)
        .rotate(Duration::from_secs(3600), rotate_audit)
        .await
        .expect("rotate on B");
    wait_until("A adopts B's rotation", || {
        state_a.auth.tokens().active_sequence() == Some(3)
    })
    .await;
    assert_eq!(
        state_b.auth.tokens().active_sequence(),
        Some(3),
        "the rotator's own live ring moved with its mutation"
    );

    assembly_a.abort_sweepers();
    assembly_b.abort_sweepers();
    drop(db);
}
