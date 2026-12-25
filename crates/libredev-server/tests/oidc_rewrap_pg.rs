//! Live-Postgres contract tests for retired OIDC access/refresh envelope
//! rewrap in the existing bounded `SecretRewrapper` pass.
//!
//! These tests are written for the same opt-in Postgres policy as the other
//! `*_pg` suites. They cover both token columns, legacy plaintext coexistence,
//! fail-closed AAD/version handling, retained decryption keys, active-version
//! writes, concurrent CAS winners, work bounds, and boot cadence wiring.

use std::{sync::Arc, time::Duration};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use libredev_config::{
    Deployment, EnvelopeKeyringConfig, SecretKey, VersionedSecretKey,
};
use sqlx::{Connection as _, PgConnection, PgPool, Row as _};
use uuid::Uuid;

use libredev_crypto::envelope::{Keyring, Purpose};
use libredev_db::{FreshDb, MigrateDirection, TestPg, bundled_migrations, migrate};
use libredev_server::{
    oidc::store::{IDENTITY_TABLE, IdpTokens, OidcStore, PgOidcStore},
    secrets::{
        RewrapLimits, RewrapOutcome, RewrapReport, SecretRewrapper, atrest,
        deployment_envelope_keyring,
    },
};

const KEY_V1: [u8; 32] = [0x51; 32];
const KEY_V2: [u8; 32] = [0x62; 32];
const KEY_V3: [u8; 32] = [0x73; 32];
const OIDC_ISSUER: &str = "https://idp.example.com/";

fn keyring_v1() -> Keyring {
    Keyring::new(1, KEY_V1)
}

fn keyring_v2_only() -> Keyring {
    Keyring::new(2, KEY_V2)
}

/// Post-rotation keyring: v2 active, v1 retained for decryption.
fn keyring_v2_with_v1() -> Keyring {
    let mut keyring = keyring_v2_only();
    keyring.add_key(1, KEY_V1).expect("retain v1");
    keyring
}

/// Assemble v2 active + v1 retained through the real deployment config seam,
/// rather than hand-building the ring at the Postgres call site.
fn configured_keyring_v2_with_v1() -> Arc<Keyring> {
    let config = Deployment {
        secret_key: Some(SecretKey::parse(&"51".repeat(32)).expect("legacy v1 root")),
        envelope_keyring: EnvelopeKeyringConfig::new(
            VersionedSecretKey::new(
                2,
                SecretKey::parse(&"62".repeat(32)).expect("active v2 root"),
            ),
            vec![VersionedSecretKey::new(
                1,
                SecretKey::parse(&"51".repeat(32)).expect("retained v1 root"),
            )],
        ),
        ..Deployment::default()
    };
    deployment_envelope_keyring(&config)
        .expect("valid shared ring config")
        .expect("durable root supplies a ring")
}

/// A keyring with a gap at v2: v1 opens, v2 is unknown, and v3 is active.
fn keyring_v3_with_v1() -> Keyring {
    let mut keyring = Keyring::new(3, KEY_V3);
    keyring.add_key(1, KEY_V1).expect("retain v1");
    keyring
}

fn fast_limits(batch_rows: u32, max_batches: u32) -> RewrapLimits {
    RewrapLimits {
        batch_rows,
        max_batches,
        batch_pause: Duration::ZERO,
    }
}

async fn test_pg(tag: &str) -> Option<(TestPg, FreshDb, PgPool)> {
    let pg = match TestPg::start_or_skip().await {
        Ok(Some(pg)) => pg,
        Ok(None) => return None,
        Err(error) => panic!("[{tag}] postgres dependency failed: {error}"),
    };
    let db = pg.fresh_db(tag).await.expect("create fresh database");
    let bootstrap = db.pool().await.expect("create migration pool");
    let migrations = bundled_migrations().expect("load migrations");
    migrate(&bootstrap, &migrations, MigrateDirection::Up)
        .await
        .expect("apply migrations");
    drop(bootstrap);
    let pool = db.pool().await.expect("create multi-connection pool");
    Some((pg, db, pool))
}

fn subject(row_id: Uuid) -> String {
    format!("sub-{row_id}")
}

fn seal_oidc_token(keyring: &Keyring, row_id: Uuid, plaintext: &str) -> String {
    let (key_version, ciphertext) = atrest::seal(
        keyring,
        IDENTITY_TABLE,
        row_id,
        Purpose::OauthToken,
        plaintext.as_bytes(),
    )
    .expect("seal OIDC token");
    format!("ldv1.{key_version}.{}", STANDARD.encode(ciphertext))
}

fn decode_oidc_token(stored: &str) -> (u32, Vec<u8>) {
    let rest = stored.strip_prefix("ldv1.").expect("OIDC envelope prefix");
    let (version, body) = rest.split_once('.').expect("OIDC envelope version");
    (
        version.parse().expect("numeric OIDC key version"),
        STANDARD.decode(body).expect("OIDC ciphertext base64"),
    )
}

fn oidc_version(stored: &str) -> u32 {
    decode_oidc_token(stored).0
}

fn open_oidc_token(keyring: &Keyring, row_id: Uuid, stored: &str) -> String {
    let (key_version, ciphertext) = decode_oidc_token(stored);
    let plaintext = atrest::open(
        keyring,
        IDENTITY_TABLE,
        row_id,
        Purpose::OauthToken,
        key_version,
        &ciphertext,
    )
    .expect("open OIDC token with its original row AAD");
    String::from_utf8(plaintext).expect("OIDC token UTF-8")
}

async fn insert_oidc_row(pool: &PgPool, row_id: Uuid, access: &str, refresh: &str) {
    let user_id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO users (id, username, email, status) \
         VALUES ($1, $2, $3, 'active')",
    )
    .bind(user_id)
    .bind(format!("oidc-rewrap-{row_id}"))
    .bind(format!("oidc-rewrap-{row_id}@example.com"))
    .execute(pool)
    .await
    .expect("seed OIDC user");
    sqlx::query(
        "INSERT INTO user_identities \
         (id, user_id, method, issuer, external_id, oauth_access_token, oauth_refresh_token) \
         VALUES ($1, $2, 'oidc', $3, $4, $5, $6)",
    )
    .bind(row_id)
    .bind(user_id)
    .bind(OIDC_ISSUER)
    .bind(subject(row_id))
    .bind(access)
    .bind(refresh)
    .execute(pool)
    .await
    .expect("seed OIDC identity");
}

async fn seed_oidc_row(pool: &PgPool, keyring: &Keyring, access: &str, refresh: &str) -> Uuid {
    let row_id = Uuid::now_v7();
    let access = seal_oidc_token(keyring, row_id, access);
    let refresh = seal_oidc_token(keyring, row_id, refresh);
    insert_oidc_row(pool, row_id, &access, &refresh).await;
    row_id
}

async fn raw_oidc_tokens(pool: &PgPool, row_id: Uuid) -> (String, String) {
    let row = sqlx::query(
        "SELECT oauth_access_token, oauth_refresh_token FROM user_identities WHERE id = $1",
    )
    .bind(row_id)
    .fetch_one(pool)
    .await
    .expect("read raw OIDC tokens");
    (
        row.try_get("oauth_access_token").expect("access token"),
        row.try_get("oauth_refresh_token").expect("refresh token"),
    )
}

fn ran(outcome: RewrapOutcome) -> RewrapReport {
    let RewrapOutcome::Ran(report) = outcome else {
        panic!("elected rewrap pass must run");
    };
    report
}

/// Both columns move from v1 to v2 without changing plaintext or row binding.
/// The rotated store can still read v1 before the sweep, dry-run writes nothing,
/// and a second live pass is idempotent.
#[tokio::test]
async fn retired_access_and_refresh_rewrap_with_retained_decryption_keys() {
    let Some((_pg, _db, pool)) = test_pg("oidc_rewrap_round_trip").await else {
        return;
    };
    let row_id = seed_oidc_row(&pool, &keyring_v1(), "access-v1", "refresh-v1").await;
    let before = raw_oidc_tokens(&pool, row_id).await;
    assert_eq!(oidc_version(&before.0), 1);
    assert_eq!(oidc_version(&before.1), 1);

    let rotated = Arc::new(keyring_v2_with_v1());
    let store = PgOidcStore::with_keyring(pool.clone(), Arc::clone(&rotated));
    let retained = store
        .identity_tokens(OIDC_ISSUER, &subject(row_id))
        .await
        .expect("old-version read")
        .expect("identity exists");
    assert_eq!(retained.access_token.as_deref(), Some("access-v1"));
    assert_eq!(retained.refresh_token.as_deref(), Some("refresh-v1"));
    assert_eq!(
        raw_oidc_tokens(&pool, row_id).await,
        before,
        "reading an old envelope is not the background rewrap path"
    );

    let rewrapper = SecretRewrapper::new(pool.clone(), Some(Arc::clone(&rotated)))
        .with_limits(fast_limits(20, 2));
    let dry = ran(
        rewrapper
            .rewrap_once_dry_run()
            .await
            .expect("dry rewrap"),
    );
    assert_eq!(dry.scanned, 2);
    assert_eq!(dry.would_rewrap, 2);
    assert_eq!(dry.rewrapped, 0);
    assert_eq!(raw_oidc_tokens(&pool, row_id).await, before);

    let report = ran(rewrapper.rewrap_once().await.expect("live rewrap"));
    assert_eq!(report.scanned, 2, "access and refresh count independently");
    assert_eq!(report.rewrapped, 2);
    assert_eq!(report.concurrent_skips, 0);
    assert_eq!(report.unreadable, 0);

    let after = raw_oidc_tokens(&pool, row_id).await;
    assert_ne!(after.0, before.0, "persisted access bytes actually change");
    assert_ne!(after.1, before.1, "persisted refresh bytes actually change");
    assert_eq!(oidc_version(&after.0), 2);
    assert_eq!(oidc_version(&after.1), 2);
    assert_eq!(open_oidc_token(&rotated, row_id, &after.0), "access-v1");
    assert_eq!(open_oidc_token(&rotated, row_id, &after.1), "refresh-v1");

    let (version, ciphertext) = decode_oidc_token(&after.0);
    assert!(
        atrest::open(
            &rotated,
            IDENTITY_TABLE,
            Uuid::now_v7(),
            Purpose::OauthToken,
            version,
            &ciphertext,
        )
        .is_err(),
        "rewrap preserves rather than weakens the identity-row AAD"
    );

    let second = ran(rewrapper.rewrap_once().await.expect("second rewrap"));
    assert_eq!(second.scanned, 0);
    assert_eq!(second.rewrapped, 0);
    assert_eq!(raw_oidc_tokens(&pool, row_id).await, after);

    // Servicing the backlog did not discard v1 from the rotated keyring: a
    // different old row still decrypts through the normal read path afterwards.
    let retained_row =
        seed_oidc_row(&pool, &keyring_v1(), "still-v1", "refresh-still-v1").await;
    let retained_after_sweep = store
        .identity_tokens(OIDC_ISSUER, &subject(retained_row))
        .await
        .expect("retained v1 read after rewrap")
        .expect("retained identity exists");
    assert_eq!(retained_after_sweep.access_token.as_deref(), Some("still-v1"));
    assert_eq!(
        retained_after_sweep.refresh_token.as_deref(),
        Some("refresh-still-v1")
    );
}

/// A retired envelope and legacy plaintext can coexist in one identity. The
/// sweep touches only the envelope; the pre-existing read-upgrade still owns
/// the plaintext column and seals it at the active version on read.
#[tokio::test]
async fn legacy_plaintext_coexists_without_becoming_a_sweep_candidate() {
    let Some((_pg, _db, pool)) = test_pg("oidc_rewrap_legacy_coexistence").await else {
        return;
    };
    let row_id = Uuid::now_v7();
    let old_access = seal_oidc_token(&keyring_v1(), row_id, "access-v1");
    insert_oidc_row(&pool, row_id, &old_access, "legacy-refresh").await;

    let rotated = Arc::new(keyring_v2_with_v1());
    let report = ran(
        SecretRewrapper::new(pool.clone(), Some(Arc::clone(&rotated)))
            .rewrap_once()
            .await
            .expect("rewrap mixed row"),
    );
    assert_eq!(report.scanned, 1);
    assert_eq!(report.rewrapped, 1);
    assert_eq!(report.unreadable, 0);

    let (access, refresh) = raw_oidc_tokens(&pool, row_id).await;
    assert_eq!(oidc_version(&access), 2);
    assert_eq!(open_oidc_token(&rotated, row_id, &access), "access-v1");
    assert_eq!(refresh, "legacy-refresh", "the sweep never rewrites plaintext");

    let store = PgOidcStore::with_keyring(pool.clone(), Arc::clone(&rotated));
    let tokens = store
        .identity_tokens(OIDC_ISSUER, &subject(row_id))
        .await
        .expect("mixed row read")
        .expect("identity exists");
    assert_eq!(tokens.access_token.as_deref(), Some("access-v1"));
    assert_eq!(tokens.refresh_token.as_deref(), Some("legacy-refresh"));
    let (access_after_read, refresh_after_read) = raw_oidc_tokens(&pool, row_id).await;
    assert_eq!(access_after_read, access);
    assert_eq!(oidc_version(&refresh_after_read), 2);
    assert_eq!(
        open_oidc_token(&rotated, row_id, &refresh_after_read),
        "legacy-refresh"
    );
}

/// Wrong-row AAD and an unknown retired key version are both unreadable and
/// byte-preserving. Neither failure is guessed at or rewritten under v3.
#[tokio::test]
async fn wrong_aad_and_unknown_retired_version_fail_closed() {
    let Some((_pg, _db, pool)) = test_pg("oidc_rewrap_fail_closed").await else {
        return;
    };
    let wrong_aad_id = Uuid::now_v7();
    let wrong_aad = seal_oidc_token(&keyring_v1(), Uuid::now_v7(), "wrong-row");
    insert_oidc_row(&pool, wrong_aad_id, &wrong_aad, "").await;

    let unknown_version_id = Uuid::now_v7();
    let unknown_version = seal_oidc_token(&keyring_v2_only(), unknown_version_id, "unknown-v2");
    insert_oidc_row(&pool, unknown_version_id, &unknown_version, "").await;

    let before_wrong_aad = raw_oidc_tokens(&pool, wrong_aad_id).await;
    let before_unknown = raw_oidc_tokens(&pool, unknown_version_id).await;
    let rotated = Arc::new(keyring_v3_with_v1());
    let report = ran(
        SecretRewrapper::new(pool.clone(), Some(Arc::clone(&rotated)))
            .rewrap_once()
            .await
            .expect("fail-closed rewrap"),
    );
    assert_eq!(report.scanned, 2);
    assert_eq!(report.rewrapped, 0);
    assert_eq!(report.unreadable, 2);
    assert_eq!(raw_oidc_tokens(&pool, wrong_aad_id).await, before_wrong_aad);
    assert_eq!(raw_oidc_tokens(&pool, unknown_version_id).await, before_unknown);

    let (version, ciphertext) = decode_oidc_token(&wrong_aad);
    assert!(
        atrest::open(
            &rotated,
            IDENTITY_TABLE,
            wrong_aad_id,
            Purpose::OauthToken,
            version,
            &ciphertext,
        )
        .is_err()
    );
    let (version, ciphertext) = decode_oidc_token(&unknown_version);
    assert!(
        atrest::open(
            &rotated,
            IDENTITY_TABLE,
            unknown_version_id,
            Purpose::OauthToken,
            version,
            &ciphertext,
        )
        .is_err(),
        "v2 is below active v3 but absent from the retained keyring"
    );
}

/// The real config-assembled ring drives both ordinary OIDC writes and the
/// background rewrap worker. Old rows still open through retained v1 before
/// the sweep, and both write paths select the same active v2.
#[tokio::test]
async fn configured_new_writes_and_rewrap_share_the_active_version() {
    let Some((_pg, _db, pool)) = test_pg("oidc_rewrap_active_writes").await else {
        return;
    };
    let write_row = seed_oidc_row(&pool, &keyring_v1(), "old-access", "old-refresh").await;
    let rewrap_row = seed_oidc_row(&pool, &keyring_v1(), "rewrap-access", "rewrap-refresh").await;
    let before = raw_oidc_tokens(&pool, write_row).await;
    let rotated = configured_keyring_v2_with_v1();
    let store = PgOidcStore::with_keyring(pool.clone(), Arc::clone(&rotated));

    let retained = store
        .identity_tokens(OIDC_ISSUER, &subject(rewrap_row))
        .await
        .expect("configured retained-v1 read")
        .expect("rewrap identity exists");
    assert_eq!(retained.access_token.as_deref(), Some("rewrap-access"));
    assert_eq!(retained.refresh_token.as_deref(), Some("rewrap-refresh"));

    store
        .refresh_identity(
            OIDC_ISSUER,
            &subject(write_row),
            &IdpTokens {
                access_token: Some("new-access".to_owned()),
                refresh_token: Some("new-refresh".to_owned()),
                expiry: None,
            },
            &serde_json::json!({"sub": subject(write_row)}),
        )
        .await
        .expect("refresh with config-assembled keyring");

    let after = raw_oidc_tokens(&pool, write_row).await;
    assert_ne!(after.0, before.0);
    assert_ne!(after.1, before.1);
    assert_eq!(oidc_version(&after.0), 2);
    assert_eq!(oidc_version(&after.1), 2);
    assert_eq!(open_oidc_token(&rotated, write_row, &after.0), "new-access");
    assert_eq!(open_oidc_token(&rotated, write_row, &after.1), "new-refresh");

    let report = ran(
        SecretRewrapper::new(pool.clone(), Arc::clone(&rotated))
            .rewrap_once()
            .await
            .expect("rewrap with the same config-assembled Arc"),
    );
    assert_eq!(report.scanned, 2, "only the still-v1 row is a candidate");
    assert_eq!(report.rewrapped, 2);
    assert_eq!(report.unreadable, 0);
    let rewrapped = raw_oidc_tokens(&pool, rewrap_row).await;
    assert_eq!(oidc_version(&rewrapped.0), 2);
    assert_eq!(oidc_version(&rewrapped.1), 2);
    assert_eq!(
        open_oidc_token(&rotated, rewrap_row, &rewrapped.0),
        "rewrap-access"
    );
    assert_eq!(
        open_oidc_token(&rotated, rewrap_row, &rewrapped.1),
        "rewrap-refresh"
    );
}

/// A concurrent refresh wins the exact-text CAS. The sweep does not retry in a
/// loop or overwrite the winner, and the next bounded pass has no candidate.
#[tokio::test]
async fn concurrent_refresh_wins_cas_and_retry_is_bounded() {
    let Some((_pg, db, pool)) = test_pg("oidc_rewrap_concurrent_cas").await else {
        return;
    };
    let row_id = Uuid::now_v7();
    let old_access = seal_oidc_token(&keyring_v1(), row_id, "stale-access");
    let old_refresh = seal_oidc_token(&keyring_v1(), row_id, "stale-refresh");
    insert_oidc_row(&pool, row_id, &old_access, &old_refresh).await;
    let rotated = Arc::new(keyring_v2_with_v1());
    let writer_access = seal_oidc_token(&rotated, row_id, "concurrent-access");
    let writer_refresh = seal_oidc_token(&rotated, row_id, "concurrent-refresh");

    let mut writer = PgConnection::connect(&db.url)
        .await
        .expect("connect concurrent writer");
    let mut writer_tx = writer.begin().await.expect("begin concurrent writer");
    sqlx::query(
        "UPDATE user_identities \
         SET oauth_access_token = $2, oauth_refresh_token = $3 WHERE id = $1",
    )
    .bind(row_id)
    .bind(&writer_access)
    .bind(&writer_refresh)
    .execute(&mut *writer_tx)
    .await
    .expect("writer holds the identity row lock");

    let sweep_pool = pool.clone();
    let sweep_keyring = Arc::clone(&rotated);
    let sweep = tokio::spawn(async move {
        SecretRewrapper::new(sweep_pool, Some(sweep_keyring))
            .rewrap_once()
            .await
    });

    let mut blocked = false;
    for _ in 0..500 {
        let waiting: i64 = sqlx::query_scalar(
            "SELECT count(*)::bigint FROM pg_stat_activity \
             WHERE datname = current_database() AND pid <> pg_backend_pid() \
               AND wait_event_type = 'Lock' \
               AND query LIKE '%SET oauth_access_token = $2%'",
        )
        .fetch_one(&pool)
        .await
        .expect("poll OIDC CAS lock wait");
        if waiting > 0 {
            blocked = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(
        blocked,
        "the OIDC rewrap CAS never reached its row-lock rendezvous"
    );
    writer_tx.commit().await.expect("commit concurrent refresh");

    let report = ran(sweep.await.expect("sweep task").expect("CAS pass"));
    assert_eq!(report.scanned, 2);
    assert_eq!(report.rewrapped, 0);
    assert_eq!(
        report.concurrent_skips, 2,
        "both token columns keep the writer's bytes"
    );
    let (final_access, final_refresh) = raw_oidc_tokens(&pool, row_id).await;
    assert_eq!(final_access, writer_access);
    assert_eq!(final_refresh, writer_refresh);
    assert_eq!(
        open_oidc_token(&rotated, row_id, &final_access),
        "concurrent-access"
    );
    assert_eq!(
        open_oidc_token(&rotated, row_id, &final_refresh),
        "concurrent-refresh"
    );

    let retry = ran(
        SecretRewrapper::new(pool.clone(), Some(Arc::clone(&rotated)))
            .rewrap_once()
            .await
            .expect("bounded retry pass"),
    );
    assert_eq!(retry.scanned, 0, "the active concurrent write is not retried");
    assert_eq!(retry.concurrent_skips, 0);
    assert_eq!(raw_oidc_tokens(&pool, row_id).await.0, writer_access);
}

/// One-row/one-batch limits apply to OIDC identity discovery just as they do to
/// the mirror tables; a backlog converges over bounded passes, not an inner
/// retry loop.
#[tokio::test]
async fn oidc_backlog_converges_under_batch_and_retry_bounds() {
    let Some((_pg, _db, pool)) = test_pg("oidc_rewrap_bounded").await else {
        return;
    };
    let mut rows = Vec::new();
    for index in 0..3 {
        let row_id = Uuid::now_v7();
        let access = seal_oidc_token(&keyring_v1(), row_id, &format!("access-{index}"));
        insert_oidc_row(&pool, row_id, &access, "").await;
        rows.push((row_id, format!("access-{index}")));
    }

    let rotated = Arc::new(keyring_v2_with_v1());
    let rewrapper = SecretRewrapper::new(pool.clone(), Some(Arc::clone(&rotated)))
        .with_limits(fast_limits(1, 1));
    for _ in 0..3 {
        let report = ran(rewrapper.rewrap_once().await.expect("bounded OIDC pass"));
        assert_eq!(report.scanned, 1);
        assert_eq!(report.rewrapped, 1);
        assert_eq!(report.concurrent_skips, 0);
    }
    let quiet = ran(rewrapper.rewrap_once().await.expect("final quiet pass"));
    assert_eq!(quiet.scanned, 0);
    assert!(!quiet.truncated);

    for (row_id, expected) in rows {
        let (access, refresh) = raw_oidc_tokens(&pool, row_id).await;
        assert_eq!(oidc_version(&access), 2);
        assert_eq!(open_oidc_token(&rotated, row_id, &access), expected);
        assert_eq!(refresh, "");
    }
}

/// Boot has one `SecretRewrapper` election/cadence. The OIDC drain, new-write
/// store, and secrets service all receive the one config-assembled Arc rather
/// than independent single-version constructions.
#[test]
fn boot_wires_oidc_into_the_existing_rewrap_cadence_and_keyring() {
    let boot = include_str!("../src/boot.rs");
    let handlers = include_str!("../src/oidc/handlers.rs");
    let rewrap = include_str!("../src/secrets/rewrap.rs");
    assert_eq!(boot.matches("crate::secrets::SecretRewrapper::new").count(), 1);
    assert!(boot.contains(
        "let shared_envelope_keyring = crate::secrets::deployment_envelope_keyring(&deployment)?;"
    ));
    assert!(boot.contains("SecretsService::new_shared"));
    assert!(boot.contains("db.clone(),\n            shared_envelope_keyring,"));
    assert!(boot.contains(".spawn_sweeper(crate::secrets::rewrap::DEFAULT_TICK)"));
    assert!(handlers.contains("return Ok(Some(secrets.keyring()));"));
    assert!(rewrap.contains("self.drain_oidc(tx, keyring, active, dry_run, report)"));
}
