//! Real-Postgres tests for the HA control-plane shared state: the
//! role-cache epoch triggers + notify (migration 0039 + `ha::cache_sync` +
//! `authorization::adopt_shared_role_epoch`), the cross-replica replay
//! ledger (`token_replay_state` + `ha::replay`), and the root-derived dial
//! key ring with epoch rotation (`ha::dial_keys`).
//!
//! KNOWN TRAP: `TestPg` drop reaps its container; every helper keeps the
//! handle alive for the duration of the test.

#![allow(clippy::pedantic)]

use std::sync::Arc;
use std::time::Duration;

use libredev_db::testutil::{FreshDb, TestPg};
use libredev_mesh_proto::dial::{
    DialExpectations, DialScope, decode_claims_unverified, verify_dial_jwt,
};
use libredev_server::authorization::adopt_shared_role_epoch;
use libredev_server::ha::cache_sync::ROLE_CACHE_CHANNEL;
use libredev_server::ha::dial_keys::{
    DIAL_KEYS_CHANNEL, build_minter, current_epoch, mesh_token_seed, mesh_tokens,
    spawn_rotation_listener,
};
use libredev_server::ha::replay::{
    DialMintLedger, NAMESPACE_DIAL, NAMESPACE_RELAY_TOKEN, claim, is_claimed, prune,
};
use sqlx::PgPool;
use sqlx::postgres::{PgListener, PgPoolOptions};
use uuid::Uuid;

async fn start(tag: &str) -> Option<(TestPg, FreshDb, PgPool)> {
    let Some(pg) = TestPg::start_or_skip()
        .await
        .expect("classify test Postgres availability")
    else {
        eprintln!("SKIP {tag}: Postgres is unavailable");
        return None;
    };
    let fresh = pg.fresh_db(tag).await.expect("fresh database");
    let pool = PgPoolOptions::new()
        .max_connections(6)
        .connect(&fresh.url)
        .await
        .expect("connect pool");
    let migrations = libredev_db::bundled_migrations().expect("bundled migrations");
    libredev_db::migrate(&pool, &migrations, libredev_db::MigrateDirection::Up)
        .await
        .expect("migrate fresh database");
    Some((pg, fresh, pool))
}

async fn second_pool(fresh: &FreshDb) -> PgPool {
    PgPoolOptions::new()
        .max_connections(4)
        .connect(&fresh.url)
        .await
        .expect("connect second pool")
}

async fn wait_until<F, Fut>(what: &str, mut probe: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    for _ in 0..400 {
        if probe().await {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("condition never held: {what}");
}

/// Every grant-affecting table bumps the shared epoch through its trigger,
/// and the bump reaches LISTEN clients with the new epoch as payload - the
/// cross-replica invalidation signal `ha::cache_sync` consumes.
#[tokio::test]
async fn role_cache_writes_bump_the_shared_epoch_and_notify() {
    let Some((_pg, _fresh, pool)) = start("ha_rolecache").await else {
        return;
    };
    // All five writers are wired.
    let triggers: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM pg_trigger t JOIN pg_class c ON c.oid = t.tgrelid
         WHERE NOT t.tgisinternal AND t.tgname LIKE '%_role_cache_touch'",
    )
    .fetch_one(&pool)
    .await
    .expect("trigger count");
    assert_eq!(triggers, 5, "one trigger per grant-affecting table");

    let mut listener = PgListener::connect_with(&pool).await.expect("listener");
    listener.listen(ROLE_CACHE_CHANNEL).await.expect("listen");

    let epoch_before: i64 =
        sqlx::query_scalar("SELECT epoch FROM coordination_state WHERE key = 'role_cache'")
            .fetch_one(&pool)
            .await
            .expect("epoch");

    let role = Uuid::new_v4();
    let mut tx = pool.begin().await.expect("tx");
    sqlx::query(
        "INSERT INTO roles (id, organization_id, name, display_name, is_system) \
         VALUES ($1, NULL, $2, $2, false)",
    )
    .bind(role)
    .bind(format!("ha-probe-role-{role}"))
    .execute(&mut *tx)
    .await
    .expect("seed role (fires the trigger)");
    tx.commit().await.expect("commit");

    let notification = tokio::time::timeout(Duration::from_secs(10), listener.recv())
        .await
        .expect("notify arrives at commit")
        .expect("listener alive");
    let announced: i64 = notification.payload().parse().expect("epoch payload");
    assert_eq!(announced, epoch_before + 1, "the payload IS the new epoch");
    let epoch_after: i64 =
        sqlx::query_scalar("SELECT epoch FROM coordination_state WHERE key = 'role_cache'")
            .fetch_one(&pool)
            .await
            .expect("epoch");
    assert_eq!(epoch_after, announced);

    // A rolled-back grant-affecting write must neither bump nor notify.
    let mut tx = pool.begin().await.expect("tx");
    sqlx::query("DELETE FROM roles WHERE id = $1")
        .bind(role)
        .execute(&mut *tx)
        .await
        .expect("delete in tx");
    tx.rollback().await.expect("rollback");
    let quiet = tokio::time::timeout(Duration::from_millis(300), listener.recv()).await;
    assert!(quiet.is_err(), "a rolled-back write notifies nothing");

    // Adoption is the monotone merge the listener performs; stale epochs
    // must never undo it (this protects in-flight fetches on every replica).
    adopt_shared_role_epoch(u64::try_from(announced).expect("epoch"));
    adopt_shared_role_epoch(u64::try_from(epoch_before).expect("epoch"));
}

/// The shared JTI ledger arbitrates across replicas: the same (namespace,
/// jti) can be claimed by exactly one connection, namespaces isolate,
/// the probe sees claims, and prune only drops expired rows.
#[tokio::test]
async fn replay_ledger_claims_are_cross_replica_exclusive() {
    let Some((_pg, fresh, pool)) = start("ha_replay").await else {
        return;
    };
    let other = second_pool(&fresh).await;
    let jti = Uuid::new_v4().to_string();
    let future = chrono::Utc::now().timestamp() + 3600;

    assert!(
        claim(&pool, NAMESPACE_DIAL, &jti, Some(Uuid::new_v4()), future)
            .await
            .expect("claim A"),
        "the first claim wins"
    );
    assert!(
        !claim(&pool, NAMESPACE_DIAL, &jti, None, future)
            .await
            .expect("re-claim"),
        "the same replica cannot double-claim"
    );
    assert!(
        !claim(&other, NAMESPACE_DIAL, &jti, None, future)
            .await
            .expect("cross claim"),
        "another replica cannot consume an already-consumed jti"
    );
    assert!(
        claim(&other, NAMESPACE_RELAY_TOKEN, &jti, None, future)
            .await
            .expect("namespace claim"),
        "namespaces are independent ledgers"
    );
    assert!(
        is_claimed(&other, NAMESPACE_DIAL, &jti)
            .await
            .expect("probe")
    );

    // Prune removes only expired rows.
    let expired = Uuid::new_v4().to_string();
    claim(&pool, NAMESPACE_DIAL, &expired, None, 100)
        .await
        .expect("expired claim");
    let removed = prune(&pool, chrono::Utc::now().timestamp())
        .await
        .expect("prune");
    assert_eq!(removed, 1, "only the expired row is replay-proof garbage");
    assert!(
        !is_claimed(&pool, NAMESPACE_DIAL, &expired)
            .await
            .expect("probe")
    );
    assert!(
        is_claimed(&pool, NAMESPACE_DIAL, &jti)
            .await
            .expect("probe")
    );
}

/// The dial key ring rotates from the shared epoch: two independent
/// minters derive the SAME key at one epoch (the cross-replica property);
/// after `bump_coordination_state` the rotation listener adopts the new
/// epoch, and pre-rotation grants still verify against the post-rotation
/// JWKS through the grace key.
#[tokio::test]
async fn dial_keys_rotate_from_the_shared_epoch_with_grace() {
    let Some((_pg, fresh, pool)) = start("ha_dialkeys").await else {
        return;
    };
    let other = second_pool(&fresh).await;
    let root = [42u8; 32];

    let epoch = current_epoch(&pool).await.expect("epoch");
    assert_eq!(epoch, 1, "0039 seeds the dial epoch at 1");

    let minter = build_minter(
        "https://ha.example",
        &root,
        epoch,
        Some(Arc::new(DialMintLedger::new(pool.clone()))),
    );
    let twin = build_minter("https://ha.example", &root, epoch, None);
    assert_eq!(
        minter.current_key().kid(),
        twin.current_key().kid(),
        "independent replicas derive the same dial key"
    );

    // Mint a pre-rotation grant now, to verify it AFTER the rotation.
    let subject = Uuid::new_v4();
    let scope = DialScope::terminal(Uuid::new_v4(), Uuid::new_v4());
    let token = minter
        .current_key()
        .sign_dial(
            "https://ha.example",
            subject,
            scope.clone(),
            "nonce",
            Uuid::new_v4(),
            chrono::Utc::now(),
            libredev_mesh_proto::dial::DIAL_TTL_MAX,
        )
        .expect("mint");

    spawn_rotation_listener(pool.clone(), root, Arc::clone(&minter))
        .await
        .expect("rotation listener starts");

    let old_kid = minter.current_key().kid().to_owned();
    // The bump happens on the OTHER pool: rotation crosses replicas.
    let bump: i64 = sqlx::query_scalar("SELECT bump_coordination_state('dial_keys', $1)")
        .bind(DIAL_KEYS_CHANNEL)
        .fetch_one(&other)
        .await
        .expect("rotate from the OTHER replica");
    assert_eq!(bump, 2);

    wait_until("rotation listener adopted epoch 2", || async {
        minter.current_key().kid() != old_kid
    })
    .await;

    let doc = minter.jwks();
    assert_eq!(doc.keys.len(), 2, "current + grace are published together");
    let kids: Vec<&str> = doc.keys.iter().map(|key| key.kid.as_str()).collect();
    assert!(
        kids.contains(&old_kid.as_str()),
        "the outgoing key keeps verifying"
    );

    // Pre-rotation grants verify against the post-rotation document...
    verify_dial_jwt(
        &token,
        &doc,
        &DialExpectations::new(subject, scope),
        chrono::Utc::now(),
    )
    .expect("grace: pre-rotation grants still verify");

    // ...fresh mints use the new key, and the mint mirrors its jti into the
    // shared ledger (recorded best-effort by the minter's recorder).
    let fresh_ticket = minter
        .mint(
            subject,
            DialScope::terminal(Uuid::new_v4(), Uuid::new_v4()),
            "n2",
        )
        .expect("mint after rotation");
    assert_ne!(minter.current_key().kid(), old_kid);
    wait_until("mint ledger mirror recorded the jti", || async {
        let Ok(claims) = decode_claims_unverified(&fresh_ticket.jwt) else {
            return false;
        };
        is_claimed(&other, NAMESPACE_DIAL, &claims.jti)
            .await
            .unwrap_or(false)
    })
    .await;

    // Mesh admission tokens are deployment-shared by derivation.
    assert_eq!(mesh_token_seed(&root), mesh_token_seed(&root));
    assert_eq!(
        mesh_tokens(&root).kid(),
        mesh_tokens(&{ root }).kid(),
        "every replica derives the same resume/relay kid"
    );
    assert_ne!(mesh_tokens(&root).kid(), mesh_tokens(&[7u8; 32]).kid());
}
