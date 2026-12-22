//! Real-Postgres gates for the R6-A MFA store lane: the durable
//! [`PgMfaStore`] round-trips (passkeys against the unique credential index,
//! the staged-TOTP model with the 0015 `totp_key_version` mirror, atomic
//! recovery-code replacement with single-use consumption), the envelope
//! seed box boot pairs with it, and the backend-selection proofs
//! (`boot::build_mfa_store` and a full `boot::assemble` write through to the
//! real `user_passkeys`/`user_security` tables).
//!
//! Gating follows the repo `*_pg.rs` pattern exactly: `TestPg::start_or_skip`
//! skips only on classified dependency unavailability outside CI, every test
//! runs on its own migrated database, and `TestPg`/`FreshDb` stay alive for
//! the whole test.

use std::sync::Arc;

use chrono::{DateTime, Utc};
use libredev_config::{Deployment, SecretKey, SecretString};
use libredev_crypto::{envelope::Keyring, ring::FIRST_SEQUENCE};
use libredev_db::{FreshDb, MigrateDirection, TestPg, bundled_migrations, migrate};
use libredev_server::{
    authn::store::StoreError,
    boot::{self, StoreSelection},
    mfa::{
        EnvelopeSecretBox, MfaStore, SEALED_TEXT_PREFIX, SecretBox,
        recovery::RecoveryCodeHasher,
        store::{NewPasskey, PgMfaStore},
    },
};
use sqlx::{PgPool, Row as _};
use uuid::Uuid;

const LEGACY_SEED: &str = "JBSWY3DPEHPK3PXP";

/// Skip-or-start per the `*_pg` policy; the returned database is migrated to
/// head (including 0015) and kept alive together with its backing store.
async fn migrated_pool(tag: &str) -> Option<(TestPg, FreshDb, PgPool)> {
    let Some(pg) = TestPg::start_or_skip()
        .await
        .expect("classify test Postgres availability")
    else {
        eprintln!("SKIP {tag}: Postgres is unavailable");
        return None;
    };
    let fresh = pg.fresh_db(tag).await.expect("fresh database");
    let pool = fresh.pool().await.expect("pool for fresh database");
    let migrations = bundled_migrations().expect("load migrations");
    let outcome = migrate(&pool, &migrations, MigrateDirection::Up)
        .await
        .expect("migrate");
    assert_eq!(
        outcome.applied.len(),
        migrations.len(),
        "0015 is part of the bundled set and a fresh database applies all of it"
    );
    Some((pg, fresh, pool))
}

fn new_passkey(user_id: Uuid, credential: &[u8]) -> NewPasskey {
    NewPasskey {
        user_id,
        credential_id: credential.to_vec(),
        public_key: vec![0xa5, 0x01],
        nickname: "laptop".to_owned(),
        transports: vec!["internal".to_owned(), "usb".to_owned()],
        discoverable: true,
        sign_count: 0,
    }
}

fn envelope_box() -> EnvelopeSecretBox {
    EnvelopeSecretBox::new(Arc::new(Keyring::new(FIRST_SEQUENCE, [9u8; 32])))
}

// ---------------------------------------------------------------------------
// Passkeys
// ---------------------------------------------------------------------------

#[tokio::test]
async fn passkey_round_trip_on_postgres() {
    let Some((_pg, _fresh, pool)) = migrated_pool("mfapasskey").await else {
        return;
    };
    let store = PgMfaStore::new(pool.clone());
    let user = Uuid::now_v7();
    let stranger = Uuid::now_v7();

    let created = store
        .create_passkey(new_passkey(user, b"cred-1"))
        .await
        .expect("create");
    assert_eq!(created.user_id, user);
    assert!(created.last_used_at.is_none());

    // The `user_passkeys_credential` unique index surfaces as Conflict.
    assert!(matches!(
        store.create_passkey(new_passkey(stranger, b"cred-1")).await,
        Err(StoreError::Conflict(_))
    ));

    let listed = store.list_passkeys(user).await.expect("list");
    assert_eq!(listed.len(), 1);
    assert_eq!(
        listed[0].transports,
        vec!["internal".to_owned(), "usb".to_owned()]
    );

    let found = store
        .find_passkey(created.id)
        .await
        .expect("find")
        .expect("row");
    assert_eq!(found.public_key, vec![0xa5, 0x01]);
    let by_credential = store
        .find_passkey_by_credential_id(b"cred-1")
        .await
        .expect("find by credential")
        .expect("row");
    assert_eq!(by_credential.id, created.id);

    assert_eq!(store.count_passkeys(user).await.expect("count"), 1);
    assert!(
        store
            .has_discoverable_passkey(user)
            .await
            .expect("discoverable")
    );
    assert!(
        !store
            .has_discoverable_passkey(stranger)
            .await
            .expect("discoverable")
    );

    // Assertion touch clamps counter rewinds and stamps usage (the handler
    // passes the fresh authenticator counter).
    store.touch_passkey(created.id, 5).await.expect("touch");
    store.touch_passkey(created.id, 3).await.expect("touch");
    let touched = store
        .find_passkey(created.id)
        .await
        .expect("find")
        .expect("touched");
    assert_eq!(touched.sign_count, 5);
    assert!(touched.last_used_at.is_some());

    // Deletion echoes the row for the audit trail; a second delete is None.
    let deleted = store
        .delete_passkey(created.id)
        .await
        .expect("delete")
        .expect("deleted row");
    assert_eq!(deleted.nickname, "laptop");
    assert!(
        store
            .delete_passkey(created.id)
            .await
            .expect("second delete")
            .is_none()
    );
    assert_eq!(store.count_passkeys(user).await.expect("count"), 0);
}

// ---------------------------------------------------------------------------
// TOTP staging, envelope sealing, and the 0015 key-version mirror
// ---------------------------------------------------------------------------

#[tokio::test]
async fn totp_seed_seals_stamps_the_mirror_and_clears() {
    let Some((_pg, _fresh, pool)) = migrated_pool("mfatotp").await else {
        return;
    };
    let store = PgMfaStore::new(pool.clone());
    let secret_box = envelope_box();
    let user = Uuid::now_v7();

    let sealed = secret_box.seal(LEGACY_SEED).expect("seal");
    store.stage_totp(user, &sealed).await.expect("stage");

    let row = sqlx::query(
        "SELECT totp_secret, totp_key_version, totp_enabled_at FROM user_security WHERE user_id = $1",
    )
    .bind(user)
    .fetch_one(&pool)
    .await
    .expect("raw row");
    let stored: String = row.try_get("totp_secret").expect("secret");
    assert_eq!(
        stored, sealed,
        "the store persists the sealed text verbatim"
    );
    let version: Option<i32> = row.try_get("totp_key_version").expect("mirror");
    assert_eq!(
        version,
        Some(i32::try_from(FIRST_SEQUENCE).expect("fits")),
        "the sealed blob's own version is mirrored (spec 18 item 12)"
    );
    assert!(
        row.try_get::<Option<DateTime<Utc>>, _>("totp_enabled_at")
            .expect("enabled at")
            .is_none(),
        "staging leaves the factor unconfirmed (0001 staged model)"
    );

    let staged = store.security(user).await.expect("security").expect("row");
    assert!(staged.totp_enabled_at.is_none());
    assert_eq!(
        secret_box.open(&staged.totp_secret).expect("open"),
        LEGACY_SEED
    );

    store.enable_totp(user, Utc::now()).await.expect("enable");
    let enabled = store.security(user).await.expect("security").expect("row");
    assert!(enabled.totp_enabled_at.is_some());

    // Clearing the factor resets the seed, the timestamp, and the mirror.
    store.clear_totp(user).await.expect("clear");
    let cleared = sqlx::query(
        "SELECT totp_secret, totp_key_version, totp_enabled_at FROM user_security WHERE user_id = $1",
    )
    .bind(user)
    .fetch_one(&pool)
    .await
    .expect("cleared row");
    let secret: String = cleared.try_get("totp_secret").expect("secret");
    assert_eq!(secret, "");
    assert_eq!(
        cleared
            .try_get::<Option<i32>, _>("totp_key_version")
            .expect("mirror"),
        None
    );

    // Enabling without a staged seed is the in-memory store's error shape.
    assert!(matches!(
        store.enable_totp(Uuid::now_v7(), Utc::now()).await,
        Err(StoreError::Internal(_))
    ));
}

#[tokio::test]
async fn pre_0015_plaintext_rows_survive_and_reseal_on_enroll() {
    let Some((_pg, _fresh, pool)) = migrated_pool("mfalegacy").await else {
        return;
    };
    let store = PgMfaStore::new(pool.clone());
    let secret_box = envelope_box();
    let user = Uuid::now_v7();

    // A pre-sealing row: plaintext seed, mirror never stamped (0015 added
    // the column nullable, with no backfill and no rewrite).
    sqlx::query("INSERT INTO user_security (user_id, totp_secret) VALUES ($1, $2)")
        .bind(user)
        .bind(LEGACY_SEED)
        .execute(&pool)
        .await
        .expect("legacy row");

    let legacy = store.security(user).await.expect("read").expect("readable");
    assert_eq!(legacy.totp_secret, LEGACY_SEED);
    assert_eq!(
        secret_box.open(&legacy.totp_secret).expect("open"),
        LEGACY_SEED
    );
    store
        .enable_totp(user, Utc::now())
        .await
        .expect("enable legacy");

    // Re-enrollment with the sealed form stamps the mirror in place.
    let sealed = secret_box.seal(LEGACY_SEED).expect("seal");
    store.stage_totp(user, &sealed).await.expect("re-seal");
    let version: Option<i32> =
        sqlx::query_scalar("SELECT totp_key_version FROM user_security WHERE user_id = $1")
            .bind(user)
            .fetch_one(&pool)
            .await
            .expect("mirror");
    assert_eq!(version, Some(i32::try_from(FIRST_SEQUENCE).expect("fits")));
}

#[tokio::test]
async fn key_version_mirror_disagreement_fails_closed() {
    let Some((_pg, _fresh, pool)) = migrated_pool("mfamirror").await else {
        return;
    };
    let store = PgMfaStore::new(pool.clone());
    let secret_box = envelope_box();
    let user = Uuid::now_v7();

    store
        .stage_totp(user, &secret_box.seal(LEGACY_SEED).expect("seal"))
        .await
        .expect("stage");

    // A one-sided rewrite of the mirror (tamper or a half-applied rewrap)
    // makes the row unreadable, exactly like the 0013 vault contract.
    sqlx::query("UPDATE user_security SET totp_key_version = 7 WHERE user_id = $1")
        .bind(user)
        .execute(&pool)
        .await
        .expect("rewrite mirror");
    assert!(matches!(
        store.security(user).await,
        Err(StoreError::Internal(_))
    ));

    // Re-staging the plaintext (mirror back to NULL) restores the row.
    store
        .stage_totp(user, LEGACY_SEED)
        .await
        .expect("plaintext stage");
    let readable = store.security(user).await.expect("read").expect("row");
    assert_eq!(readable.totp_secret, LEGACY_SEED);
}

// ---------------------------------------------------------------------------
// Recovery codes
// ---------------------------------------------------------------------------

#[tokio::test]
async fn recovery_codes_are_hashed_single_use_and_atomically_replaced() {
    let Some((_pg, _fresh, pool)) = migrated_pool("mfarecovery").await else {
        return;
    };
    let store = PgMfaStore::new(pool.clone());
    let hasher = RecoveryCodeHasher::test_default();
    let user = Uuid::now_v7();
    let other = Uuid::now_v7();

    let codes = ["aaaa-aaaa", "bbbb-bbbb"];
    let code_hashes: Vec<Vec<u8>> = codes
        .iter()
        .map(|code| hasher.hash(code).expect("hash"))
        .collect();
    assert_eq!(
        store
            .replace_recovery_codes(user, &code_hashes)
            .await
            .expect("replace"),
        2
    );
    store
        .replace_recovery_codes(other, &code_hashes[..1])
        .await
        .expect("replace other");

    let active = store.active_recovery_codes(user).await.expect("active");
    assert_eq!(active.len(), 2);
    assert!(
        String::from_utf8_lossy(&active[0].hashed_code).starts_with("$argon2id$"),
        "codes stay argon2id PHC hashes; hashes are never encrypted or plaintext"
    );
    assert_eq!(
        store
            .count_active_recovery_codes(user)
            .await
            .expect("count"),
        2
    );

    // Single-use consumption: the conditional UPDATE flips exactly once.
    let target = active[0].id;
    let now = Utc::now();
    assert!(
        store
            .consume_recovery_code(target, now)
            .await
            .expect("consume")
    );
    assert!(
        !store
            .consume_recovery_code(target, now)
            .await
            .expect("re-consume"),
        "a used code can never be consumed twice"
    );
    assert_eq!(
        store
            .count_active_recovery_codes(user)
            .await
            .expect("count"),
        1
    );
    assert_eq!(
        store
            .count_active_recovery_codes(other)
            .await
            .expect("count"),
        1,
        "consumption is scoped to one row"
    );

    // Replacement is a whole-set swap (one transaction): the prior set,
    // used rows included, is gone.
    assert_eq!(
        store
            .replace_recovery_codes(user, &code_hashes)
            .await
            .expect("reissue"),
        2
    );
    assert_eq!(
        store
            .active_recovery_codes(user)
            .await
            .expect("active")
            .len(),
        2
    );
    assert_eq!(
        store
            .replace_recovery_codes(user, &[])
            .await
            .expect("revoke"),
        0
    );
    assert_eq!(
        store
            .count_active_recovery_codes(user)
            .await
            .expect("count"),
        0
    );
    assert_eq!(
        store
            .active_recovery_codes(user)
            .await
            .expect("active")
            .len(),
        0
    );
}

// ---------------------------------------------------------------------------
// Backend selection (boot_assembly-style proofs against the real tables)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn boot_selects_the_pg_mfa_store_when_a_database_is_configured() {
    let Some((_pg, _fresh, pool)) = migrated_pool("mfaboot").await else {
        return;
    };
    let root = [11u8; 32];
    let backends = boot::build_mfa_store(Some(&pool), Some(&root));
    assert_eq!(
        backends.selection,
        StoreSelection::PgDurable,
        "a configured database selects the durable store (R6-A)"
    );

    // The selected store writes through to the real baseline tables.
    let user = Uuid::now_v7();
    let created = backends
        .store
        .create_passkey(new_passkey(user, b"boot-cred"))
        .await
        .expect("create on the selected store");
    let rows: i64 = sqlx::query_scalar("SELECT count(*)::bigint FROM user_passkeys WHERE id = $1")
        .bind(created.id)
        .fetch_one(&pool)
        .await
        .expect("count");
    assert_eq!(rows, 1, "the boot-selected store must be Postgres-backed");

    // Seeds seal through the deployment envelope keyring and stamp the
    // 0015 mirror on the durable path.
    let sealed = backends.secret_box.seal(LEGACY_SEED).expect("seal");
    assert!(sealed.starts_with(&format!("{SEALED_TEXT_PREFIX}{FIRST_SEQUENCE}.")));
    backends
        .store
        .stage_totp(user, &sealed)
        .await
        .expect("stage");
    let version: Option<i32> =
        sqlx::query_scalar("SELECT totp_key_version FROM user_security WHERE user_id = $1")
            .bind(user)
            .fetch_one(&pool)
            .await
            .expect("mirror");
    assert_eq!(version, Some(i32::try_from(FIRST_SEQUENCE).expect("fits")));

    // Only without a database does the in-memory fallback come up.
    let memory = boot::build_mfa_store(None, Some(&root));
    assert_eq!(memory.selection, StoreSelection::InMemoryPendingSeam);
}

#[tokio::test]
async fn assemble_wires_the_pg_mfa_store_end_to_end() {
    let Some((_pg, fresh, pool)) = migrated_pool("mfaassemble").await else {
        return;
    };
    let mut deployment = Deployment {
        secret_key: Some(SecretKey::parse(&"ab".repeat(32)).expect("root key")),
        ..Deployment::default()
    };
    deployment.postgres.url = Some(SecretString::new(fresh.url.clone()));

    let mut assembly = boot::assemble(deployment, pool.clone())
        .await
        .expect("assemble boots a durable deployment");
    let mfa = assembly
        .state
        .mfa
        .clone()
        .expect("the mfa surface is mounted");

    // The assembled service's store writes straight into user_passkeys.
    let user = Uuid::now_v7();
    let created = mfa
        .store()
        .create_passkey(new_passkey(user, b"assembled"))
        .await
        .expect("assembled store is durable");
    let rows: i64 = sqlx::query_scalar("SELECT count(*)::bigint FROM user_passkeys WHERE id = $1")
        .bind(created.id)
        .fetch_one(&pool)
        .await
        .expect("count");
    assert_eq!(rows, 1);

    // And its seed box is the envelope box over the deployment root key.
    let sealed = mfa.secret_box().seal(LEGACY_SEED).expect("seal");
    assert!(
        sealed.starts_with(SEALED_TEXT_PREFIX),
        "seeds must be envelope-sealed"
    );
    assert!(!sealed.contains(LEGACY_SEED));
    mfa.store().stage_totp(user, &sealed).await.expect("stage");
    let version: Option<i32> =
        sqlx::query_scalar("SELECT totp_key_version FROM user_security WHERE user_id = $1")
            .bind(user)
            .fetch_one(&pool)
            .await
            .expect("mirror");
    assert_eq!(version, Some(i32::try_from(FIRST_SEQUENCE).expect("fits")));

    assembly.abort_sweepers();
}
