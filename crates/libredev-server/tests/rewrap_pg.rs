//! Live-Postgres coverage for the background secret rewrap sweep
//! (`secrets/rewrap.rs`, spec 18 section 4 key rotation): rows sealed under
//! retired key versions are re-sealed at the active version with the same
//! plaintext and the same AAD row binding; tampered or unreadable rows are
//! counted and left untouched; a concurrent writer always wins the CAS;
//! keyringless and non-elected replicas skip; dry runs count without
//! writing; passes are idempotent and bounded by the configured limits.
//!
//! Like the other `*_pg` suites these tests skip without a Postgres
//! dependency (`LIBREDEV_TEST_PG` or Docker); `TestPg` reaps its container
//! on drop, so every test keeps the handle, the fresh database, and the
//! pool alive for as long as the pool is used (known trap: dropping the
//! handle early kills the server under the pool).

use std::sync::Arc;
use std::time::Duration;

use sqlx::{Connection as _, PgConnection, PgPool, Row as _};
use uuid::Uuid;

use libredev_crypto::envelope::{Keyring, Purpose};
use libredev_db::{FreshDb, MigrateDirection, TestPg, bundled_migrations, migrate};
use libredev_server::secrets::{RewrapLimits, RewrapOutcome, SecretRewrapper, atrest};

const KEY_V1: [u8; 32] = [0xa1; 32];
const KEY_V2: [u8; 32] = [0xb2; 32];

/// `LockSection::SecretRewrap.key()`: the FNV-1a registry key of
/// `libredev:advisory:secret-rewrap` masked to non-negative. This literal
/// and the coord.rs registry addition (its `keys_are_stable` pins it) must
/// stay in lockstep; if the registry name ever drifts, the election test
/// below stops blocking and fails loudly.
const SECRET_REWRAP_LOCK_KEY: i64 = 1_179_029_299_564_677_477;

fn keyring_v1() -> Keyring {
    Keyring::new(1, KEY_V1)
}

/// Post-rotation keyring: v2 active, v1 retained for decrypt.
fn keyring_v2_with_v1() -> Keyring {
    let mut keyring = Keyring::new(2, KEY_V2);
    keyring.add_key(1, KEY_V1).expect("retain v1");
    keyring
}

/// Post-purge keyring: v2 only; rows still sealed under v1 cannot open.
fn keyring_v2_only() -> Keyring {
    Keyring::new(2, KEY_V2)
}

fn fast_limits(batch_rows: u32, max_batches: u32) -> RewrapLimits {
    RewrapLimits {
        batch_rows,
        max_batches,
        batch_pause: Duration::ZERO,
    }
}

/// Starts Postgres and hands back the handle together with a migrated
/// multi-connection database (the sweep holds one connection for its
/// guarded transaction while the test queries on another); callers must
/// keep all three alive for as long as the pool is used.
async fn test_pg(tag: &str) -> Option<(TestPg, FreshDb, PgPool)> {
    let pg = match TestPg::start_or_skip().await {
        Ok(Some(pg)) => pg,
        Ok(None) => return None,
        Err(error) => panic!("[{tag}] postgres dependency failed: {error}"),
    };
    let db = pg.fresh_db(tag).await.expect("create fresh database");
    let bootstrap = db.pool().await.expect("create pool");
    let migrations = bundled_migrations().expect("load migrations");
    migrate(&bootstrap, &migrations, MigrateDirection::Up)
        .await
        .expect("apply migrations");
    drop(bootstrap);
    let pool = db.pool().await.expect("create pool");
    Some((pg, db, pool))
}

/// Seeds one live vault row sealed under `keyring` through the raw at-rest
/// encoding (the store insert paths always seal at their service keyring's
/// active version, so seeding old-version rows goes direct). Returns the
/// row id.
async fn seed_vault_row(pool: &PgPool, keyring: &Keyring, plaintext: &[u8]) -> Uuid {
    let id = Uuid::now_v7();
    let (key_version, ciphertext) = atrest::seal(
        keyring,
        atrest::VAULT_TABLE,
        id,
        Purpose::VaultSecret,
        plaintext,
    )
    .expect("seal vault row");
    let blob = atrest::encode_vault_blob(key_version, &ciphertext);
    sqlx::query(
        "INSERT INTO vault_secrets (id, organization_id, name, encrypted_value, key_version, \
         env_name, enabled) VALUES ($1, $2, $3, $4, $5, $6, true)",
    )
    .bind(id)
    .bind(Uuid::now_v7())
    .bind(format!("secret-{id}"))
    .bind(&blob)
    .bind(atrest::version_column(key_version).expect("version in mirror range"))
    .bind(format!("ENV_{id}").to_uppercase().replace('-', "_"))
    .execute(pool)
    .await
    .expect("seed vault row");
    id
}

async fn seed_workspace_row(pool: &PgPool, keyring: &Keyring, plaintext: &str) -> Uuid {
    let id = Uuid::now_v7();
    let (key_version, ciphertext) = atrest::seal(
        keyring,
        atrest::WORKSPACE_TABLE,
        id,
        Purpose::WorkspaceSecret,
        plaintext.as_bytes(),
    )
    .expect("seal workspace row");
    let stored = atrest::encode_workspace_text(key_version, &ciphertext);
    sqlx::query(
        "INSERT INTO workspace_secrets (id, workspace_id, workspace_build_id, name, value, \
         env_name, source, key_version) \
         VALUES ($1, $2, $3, $4, $5, $6, 'request'::workspace_secret_source, $7)",
    )
    .bind(id)
    .bind(Uuid::now_v7())
    .bind(Uuid::now_v7())
    .bind(format!("secret-{id}"))
    .bind(&stored)
    .bind(format!("ENV_{id}").to_uppercase().replace('-', "_"))
    .bind(atrest::version_column(key_version).expect("version in mirror range"))
    .execute(pool)
    .await
    .expect("seed workspace row");
    id
}

async fn vault_row(pool: &PgPool, id: Uuid) -> (i32, Vec<u8>) {
    let row = sqlx::query("SELECT key_version, encrypted_value FROM vault_secrets WHERE id = $1")
        .bind(id)
        .fetch_one(pool)
        .await
        .expect("read vault row");
    (
        row.try_get("key_version").expect("key_version"),
        row.try_get("encrypted_value").expect("encrypted_value"),
    )
}

async fn workspace_row(pool: &PgPool, id: Uuid) -> (i32, String) {
    let row = sqlx::query("SELECT key_version, value FROM workspace_secrets WHERE id = $1")
        .bind(id)
        .fetch_one(pool)
        .await
        .expect("read workspace row");
    (
        row.try_get("key_version").expect("key_version"),
        row.try_get("value").expect("value"),
    )
}

/// Core contract: vault and workspace rows sealed under v1 are re-sealed at
/// v2 with the same plaintext under the same AAD binding (foreign row and
/// foreign table opens still fail), soft-deleted vault rows stay untouched,
/// and the second pass is a no-op (idempotency).
#[tokio::test]
async fn old_version_rows_rewrap_to_the_active_version() {
    let Some((_pg, _db, pool)) = test_pg("rewrap_round_trip").await else {
        return;
    };
    let keyring_v1 = keyring_v1();
    let vault = seed_vault_row(&pool, &keyring_v1, b"vault-plaintext").await;
    let workspace = seed_workspace_row(&pool, &keyring_v1, "workspace-plaintext").await;
    let deleted = seed_vault_row(&pool, &keyring_v1, b"deleted-plaintext").await;
    sqlx::query("UPDATE vault_secrets SET deleted_at = now() WHERE id = $1")
        .bind(deleted)
        .execute(&pool)
        .await
        .expect("soft-delete vault row");

    let rewrapper = SecretRewrapper::new(pool.clone(), Some(Arc::new(keyring_v2_with_v1())));
    let RewrapOutcome::Ran(report) = rewrapper.rewrap_once().await.expect("pass one") else {
        panic!("elected run must report counts");
    };
    assert_eq!(
        report.scanned, 2,
        "only live old-version rows are candidates"
    );
    assert_eq!(report.rewrapped, 2);
    assert_eq!(report.concurrent_skips, 0);
    assert_eq!(report.unreadable, 0);
    assert!(!report.truncated);
    assert!(!report.dry_run);

    // The vault row now rides version 2 and opens to the identical plaintext
    // under the identical AAD (table + row id + purpose).
    let (column_version, blob) = vault_row(&pool, vault).await;
    assert_eq!(column_version, 2, "mirror column followed the blob");
    let (blob_version, ciphertext) = atrest::decode_vault_blob(&blob).expect("decode vault blob");
    assert_eq!(blob_version, 2);
    let opener = keyring_v2_with_v1();
    let plaintext = atrest::open(
        &opener,
        atrest::VAULT_TABLE,
        vault,
        Purpose::VaultSecret,
        blob_version,
        &ciphertext,
    )
    .expect("AAD binding survives the rewrap");
    assert_eq!(plaintext, b"vault-plaintext");
    assert!(
        atrest::open(
            &opener,
            atrest::VAULT_TABLE,
            Uuid::now_v7(),
            Purpose::VaultSecret,
            blob_version,
            &ciphertext,
        )
        .is_err(),
        "the envelope must stay bound to its row UUID"
    );

    // Same contract for the workspace text envelope, including the purpose
    // and table half of the AAD binding.
    let (column_version, stored) = workspace_row(&pool, workspace).await;
    assert_eq!(column_version, 2);
    let (blob_version, ciphertext) =
        atrest::decode_workspace_text(&stored).expect("decode workspace text");
    assert_eq!(blob_version, 2);
    let plaintext = atrest::open(
        &opener,
        atrest::WORKSPACE_TABLE,
        workspace,
        Purpose::WorkspaceSecret,
        blob_version,
        &ciphertext,
    )
    .expect("AAD binding survives the rewrap");
    assert_eq!(plaintext, b"workspace-plaintext");
    assert!(
        atrest::open(
            &opener,
            atrest::VAULT_TABLE,
            workspace,
            Purpose::WorkspaceSecret,
            blob_version,
            &ciphertext,
        )
        .is_err(),
        "the envelope must stay bound to its table name"
    );

    // Soft-deleted rows never reach an open path and are not churned.
    let (deleted_version, _) = vault_row(&pool, deleted).await;
    assert_eq!(
        deleted_version, 1,
        "soft-deleted rows keep their old sealing"
    );

    // Idempotency: everything is at the active version now, so a second
    // pass scans nothing and changes nothing.
    let RewrapOutcome::Ran(second) = rewrapper.rewrap_once().await.expect("pass two") else {
        panic!("elected run must report counts");
    };
    assert_eq!(second.scanned, 0);
    assert_eq!(second.rewrapped, 0);
    assert_eq!(second.unreadable, 0);
}

/// Rows that do not authenticate (here: a bit flipped in the ciphertext,
/// mirror column left consistent) are counted unreadable and byte-identical
/// afterwards; healthy rows in the same batch still rewrap.
#[tokio::test]
async fn tampered_rows_are_left_untouched_and_counted() {
    let Some((_pg, _db, pool)) = test_pg("rewrap_tamper").await else {
        return;
    };
    let keyring_v1 = keyring_v1();
    let healthy = seed_vault_row(&pool, &keyring_v1, b"healthy").await;
    let tampered = seed_vault_row(&pool, &keyring_v1, b"tamper-me").await;
    let (before_version, mut before_blob) = vault_row(&pool, tampered).await;
    let last = before_blob.len() - 1;
    before_blob[last] ^= 0xff;
    sqlx::query("UPDATE vault_secrets SET encrypted_value = $2 WHERE id = $1")
        .bind(tampered)
        .bind(&before_blob)
        .execute(&pool)
        .await
        .expect("corrupt ciphertext byte");

    let rewrapper = SecretRewrapper::new(pool.clone(), Some(Arc::new(keyring_v2_with_v1())));
    let RewrapOutcome::Ran(report) = rewrapper.rewrap_once().await.expect("pass") else {
        panic!("elected run must report counts");
    };
    assert_eq!(report.scanned, 2);
    assert_eq!(report.rewrapped, 1, "the healthy row still moves");
    assert_eq!(report.unreadable, 1, "the tampered row is counted");

    let (after_version, after_blob) = vault_row(&pool, tampered).await;
    assert_eq!(after_version, before_version);
    assert_eq!(after_blob, before_blob, "a tampered row is never rewritten");
    let (healthy_version, _) = vault_row(&pool, healthy).await;
    assert_eq!(healthy_version, 2);
}

/// A row sealed under a key this keyring no longer holds (retired version)
/// fails to open and is never re-sealed: there is nothing valid to re-wrap
/// under a guessed version, so it stays exactly as found and is counted.
#[tokio::test]
async fn rows_under_unknown_key_versions_are_never_rewritten() {
    let Some((_pg, _db, pool)) = test_pg("rewrap_unknown_key").await else {
        return;
    };
    let row = seed_vault_row(&pool, &keyring_v1(), b"orphaned").await;
    let (before_version, before_blob) = vault_row(&pool, row).await;

    let rewrapper = SecretRewrapper::new(pool.clone(), Some(Arc::new(keyring_v2_only())));
    let RewrapOutcome::Ran(report) = rewrapper.rewrap_once().await.expect("pass") else {
        panic!("elected run must report counts");
    };
    assert_eq!(report.scanned, 1);
    assert_eq!(report.rewrapped, 0);
    assert_eq!(report.unreadable, 1);

    let (after_version, after_blob) = vault_row(&pool, row).await;
    assert_eq!(after_version, before_version);
    assert_eq!(after_blob, before_blob);
}

/// A concurrent committed write between the scan and the CAS wins: the CAS
/// matches zero rows, the pass counts a skip, and the stored value is the
/// writer's, never a re-seal of the pass' stale read.
#[tokio::test]
async fn concurrent_writer_wins_the_cas_and_rewrap_skips() {
    let Some((_pg, db, pool)) = test_pg("rewrap_concurrent").await else {
        return;
    };
    let row = seed_vault_row(&pool, &keyring_v1(), b"stale-read").await;
    let (stale_version, _stale_blob) = vault_row(&pool, row).await;
    assert_eq!(stale_version, 1);

    // The concurrent writer: a committed-value swap that holds the row lock
    // open while the pass is mid-CAS. Sealed at v2 with fresh plaintext,
    // exactly what a concurrent `update_vault_secret` would store.
    let mut writer = PgConnection::connect(&db.url)
        .await
        .expect("connect writer");
    let (writer_version, writer_ciphertext) = atrest::seal(
        &keyring_v2_with_v1(),
        atrest::VAULT_TABLE,
        row,
        Purpose::VaultSecret,
        b"concurrent-write",
    )
    .expect("seal writer value");
    let writer_blob = atrest::encode_vault_blob(writer_version, &writer_ciphertext);
    let mut writer_tx = writer.begin().await.expect("begin writer");
    sqlx::query("UPDATE vault_secrets SET encrypted_value = $2, key_version = $3 WHERE id = $1")
        .bind(row)
        .bind(&writer_blob)
        .bind(atrest::version_column(writer_version).expect("in range"))
        .execute(&mut *writer_tx)
        .await
        .expect("writer claims the row lock");

    let sweep_pool = pool.clone();
    let sweep = tokio::spawn(async move {
        SecretRewrapper::new(sweep_pool, Some(Arc::new(keyring_v2_with_v1())))
            .rewrap_once()
            .await
    });

    // Deterministic rendezvous: wait until the pass' UPDATE is verifiably
    // blocked on the writer's row lock (never a blind sleep).
    let mut blocked = false;
    for _ in 0..500 {
        let waiting: i64 = sqlx::query_scalar(
            "SELECT count(*)::bigint FROM pg_stat_activity \
             WHERE datname = current_database() AND pid <> pg_backend_pid() \
               AND wait_event_type = 'Lock' \
               AND query LIKE '%SET encrypted_value = $2, key_version = $3%'",
        )
        .fetch_one(&pool)
        .await
        .expect("poll lock waits");
        if waiting > 0 {
            blocked = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(
        blocked,
        "rewrap CAS never blocked on the concurrent row lock"
    );

    // The writer commits; the blocked CAS then re-evaluates against the new
    // row version, matches zero rows, and the pass must skip.
    writer_tx.commit().await.expect("commit writer");
    let RewrapOutcome::Ran(report) = sweep.await.expect("sweep task").expect("pass") else {
        panic!("elected run must report counts");
    };
    assert_eq!(report.scanned, 1);
    assert_eq!(
        report.rewrapped, 0,
        "the stale read must not clobber the writer"
    );
    assert_eq!(report.concurrent_skips, 1);

    let (final_version, final_blob) = vault_row(&pool, row).await;
    assert_eq!(final_blob, writer_blob, "the writer's envelope survives");
    let (blob_version, ciphertext) =
        atrest::decode_vault_blob(&final_blob).expect("decode final blob");
    assert_eq!(final_version, 2);
    let plaintext = atrest::open(
        &keyring_v2_with_v1(),
        atrest::VAULT_TABLE,
        row,
        Purpose::VaultSecret,
        blob_version,
        &ciphertext,
    )
    .expect("writer value opens under the current keyring");
    assert_eq!(plaintext, b"concurrent-write");
}

/// A process without the deployment root key skips the pass cleanly
/// (no DB touch, no writes), rows untouched.
#[tokio::test]
async fn keyringless_process_skips_the_pass() {
    let Some((_pg, _db, pool)) = test_pg("rewrap_keyringless").await else {
        return;
    };
    let row = seed_vault_row(&pool, &keyring_v1(), b"sealed").await;
    let (before_version, before_blob) = vault_row(&pool, row).await;

    let rewrapper = SecretRewrapper::new(pool.clone(), None);
    assert_eq!(
        rewrapper.rewrap_once().await.expect("live pass"),
        RewrapOutcome::NoKeyring
    );
    assert_eq!(
        rewrapper.rewrap_once_dry_run().await.expect("dry pass"),
        RewrapOutcome::NoKeyring
    );

    let (after_version, after_blob) = vault_row(&pool, row).await;
    assert_eq!(after_version, before_version);
    assert_eq!(after_blob, before_blob);
}

/// Spec 21 section 2.6 election: while a peer transaction holds the
/// `secret-rewrap` advisory lock, a tick is the clean skip
/// ([`RewrapOutcome::Locked`]); once the peer releases, the next pass runs.
/// The pinned key literal also guards the coord.rs registry addition.
#[tokio::test]
async fn peer_holding_the_election_lock_skips_the_pass() {
    let Some((_pg, db, pool)) = test_pg("rewrap_election").await else {
        return;
    };
    let row = seed_vault_row(&pool, &keyring_v1(), b"needs-rewrap").await;

    let mut peer = PgConnection::connect(&db.url).await.expect("connect peer");
    let mut peer_tx = peer.begin().await.expect("begin peer");
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(SECRET_REWRAP_LOCK_KEY)
        .fetch_one(&mut *peer_tx)
        .await
        .expect("peer takes the section lock");

    let rewrapper = SecretRewrapper::new(pool.clone(), Some(Arc::new(keyring_v2_with_v1())));
    assert_eq!(
        rewrapper.rewrap_once().await.expect("locked pass"),
        RewrapOutcome::Locked
    );
    let (during_version, _) = vault_row(&pool, row).await;
    assert_eq!(during_version, 1, "the losing tick did no work");

    peer_tx.commit().await.expect("release the section");
    let RewrapOutcome::Ran(report) = rewrapper.rewrap_once().await.expect("unlocked pass") else {
        panic!("elected run must report counts");
    };
    assert_eq!(report.rewrapped, 1);
}

/// Dry-run mode counts exactly what a live pass would do (rewrappable rows
/// vs unreadable rows) and writes nothing; the live pass afterwards does
/// the work.
#[tokio::test]
async fn dry_run_counts_without_writing() {
    let Some((_pg, _db, pool)) = test_pg("rewrap_dry_run").await else {
        return;
    };
    let keyring_v1 = keyring_v1();
    let healthy = seed_vault_row(&pool, &keyring_v1, b"healthy").await;
    let broken = seed_vault_row(&pool, &keyring_v1, b"broken").await;
    let (broken_version, mut broken_blob) = vault_row(&pool, broken).await;
    let last = broken_blob.len() - 1;
    broken_blob[last] ^= 0xff;
    sqlx::query("UPDATE vault_secrets SET encrypted_value = $2 WHERE id = $1")
        .bind(broken)
        .bind(&broken_blob)
        .execute(&pool)
        .await
        .expect("corrupt ciphertext byte");

    let rewrapper = SecretRewrapper::new(pool.clone(), Some(Arc::new(keyring_v2_with_v1())));
    let RewrapOutcome::Ran(dry) = rewrapper.rewrap_once_dry_run().await.expect("dry pass") else {
        panic!("elected dry run must report counts");
    };
    assert!(dry.dry_run);
    assert_eq!(dry.scanned, 2);
    assert_eq!(dry.would_rewrap, 1);
    assert_eq!(dry.unreadable, 1);
    assert_eq!(dry.rewrapped, 0);
    assert_eq!(dry.concurrent_skips, 0);

    let (healthy_version, _) = vault_row(&pool, healthy).await;
    assert_eq!(healthy_version, 1, "dry runs never write");
    let (broken_after_version, broken_after_blob) = vault_row(&pool, broken).await;
    assert_eq!(broken_after_version, broken_version);
    assert_eq!(broken_after_blob, broken_blob);

    let RewrapOutcome::Ran(live) = rewrapper.rewrap_once().await.expect("live pass") else {
        panic!("elected run must report counts");
    };
    assert_eq!(live.rewrapped, 1);
    let (healthy_version, _) = vault_row(&pool, healthy).await;
    assert_eq!(healthy_version, 2);
}

/// The run honors its limits: with a one-row batch and one batch per run, a
/// three-row backlog needs three bounded, truncated passes and a fourth
/// quiet one; every row ends at the active version with its plaintext.
#[tokio::test]
async fn passes_are_bounded_by_the_limits_and_converge() {
    let Some((_pg, _db, pool)) = test_pg("rewrap_bounded").await else {
        return;
    };
    let keyring_v1 = keyring_v1();
    let mut rows = Vec::new();
    for index in 0..3 {
        rows.push(seed_vault_row(&pool, &keyring_v1, format!("row-{index}").as_bytes()).await);
    }

    let rewrapper = SecretRewrapper::new(pool.clone(), Some(Arc::new(keyring_v2_with_v1())))
        .with_limits(fast_limits(1, 1));
    for expected_remaining in [2, 1, 0] {
        let RewrapOutcome::Ran(report) = rewrapper.rewrap_once().await.expect("bounded pass")
        else {
            panic!("elected run must report counts");
        };
        assert_eq!(report.scanned, 1, "one row per run at these limits");
        assert_eq!(report.rewrapped, 1);
        if expected_remaining > 0 {
            assert!(
                report.truncated,
                "backlog remains, the run reports truncation"
            );
        }
    }
    let RewrapOutcome::Ran(quiet) = rewrapper.rewrap_once().await.expect("final pass") else {
        panic!("elected run must report counts");
    };
    assert_eq!(quiet.scanned, 0);
    assert!(!quiet.truncated);

    let opener = keyring_v2_with_v1();
    for (index, row) in rows.iter().enumerate() {
        let (version, blob) = vault_row(&pool, *row).await;
        assert_eq!(version, 2);
        let (blob_version, ciphertext) = atrest::decode_vault_blob(&blob).expect("decode blob");
        let plaintext = atrest::open(
            &opener,
            atrest::VAULT_TABLE,
            *row,
            Purpose::VaultSecret,
            blob_version,
            &ciphertext,
        )
        .expect("row opens after rewrap");
        assert_eq!(plaintext, format!("row-{index}").into_bytes());
    }
}
