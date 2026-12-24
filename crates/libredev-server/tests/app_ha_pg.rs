//! Real-Postgres app-token HA tests. Independent pools and rings model
//! replicas; the shared ledger and coordination epoch are the authority.

use std::time::Duration;

use libredev_db::{FreshDb, MigrateDirection, TestPg, bundled_migrations, migrate};
use libredev_server::apps::{
    APP_TOKEN_TTL, AppJtiSet, AppTokenError, AppTokenRing, verify_app_grant,
    verify_app_signin_shared,
};
use libredev_server::ha::app_keys::{
    APP_KEYS_CHANNEL, adopt_epoch, current_epoch, spawn_rotation_listener,
};
use libredev_server::ha::replay::NAMESPACE_APP_SIGNIN;
use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;
use uuid::Uuid;

const ISSUER: &str = "http://control.test";
const HOST_A: &str = "alpha--devbox--alice.apps.example.com";
const HOST_B: &str = "beta--otherbox--alice.apps.example.com";
const REQUEST_A: &str = "alpha--devbox--alice.apps.example.com";
const REQUEST_B: &str = "beta--otherbox--alice.apps.example.com";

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
        .max_connections(8)
        .connect(&fresh.url)
        .await
        .expect("connect pool");
    let migrations = bundled_migrations().expect("load migrations");
    let outcome = migrate(&pool, &migrations, MigrateDirection::Up)
        .await
        .expect("migrate");
    assert_eq!(outcome.applied.len(), migrations.len());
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

fn mint_signin(ring: &AppTokenRing, user: Uuid, request_id: &str) -> String {
    ring.mint_signin(ISSUER, user, request_id, chrono::Utc::now(), APP_TOKEN_TTL)
        .expect("mint sign-in")
}

async fn verify(
    ring: &AppTokenRing,
    pool: &PgPool,
    token: &str,
    user: Uuid,
    request_id: &str,
) -> Result<libredev_server::apps::AppSigninClaims, AppTokenError> {
    verify_app_signin_shared(
        token,
        &ring.jwks(),
        Some(ISSUER),
        Some(user),
        Some(request_id),
        pool,
        chrono::Utc::now(),
    )
    .await
}

#[tokio::test]
async fn concurrent_signin_redemption_has_exactly_one_global_winner() {
    let Some((_pg, fresh, pool)) = start("app-ha-concurrent").await else {
        return;
    };
    let other = second_pool(&fresh).await;
    let root = [31_u8; 32];
    let ring_a = AppTokenRing::from_root(&root, 1);
    let ring_b = AppTokenRing::from_root(&root, 1);
    assert_eq!(ring_a.jwks(), ring_b.jwks(), "replicas publish one JWKS");
    let user = Uuid::new_v4();
    let token = mint_signin(&ring_a, user, REQUEST_A);

    let mut tasks = Vec::new();
    for index in 0..16 {
        let ring = if index % 2 == 0 {
            ring_a.clone()
        } else {
            ring_b.clone()
        };
        let pool = if index % 2 == 0 {
            pool.clone()
        } else {
            other.clone()
        };
        let token = token.clone();
        tasks.push(tokio::spawn(async move {
            verify(&ring, &pool, &token, user, REQUEST_A).await
        }));
    }
    let mut winners = 0;
    let mut replays = 0;
    for task in tasks {
        match task.await.expect("redemption task") {
            Ok(_) => winners += 1,
            Err(AppTokenError::Replayed) => replays += 1,
            Err(other) => panic!("unexpected redemption error: {other}"),
        }
    }
    assert_eq!(winners, 1, "exactly one concurrent redemption succeeds");
    assert_eq!(replays, 15, "all other replicas see the durable replay");
    let claims = verify_app_signin_shared(
        &token,
        &ring_a.jwks(),
        None,
        None,
        None,
        &pool,
        chrono::Utc::now(),
    )
    .await;
    assert!(matches!(claims, Err(AppTokenError::Replayed)));
    let rows: i64 =
        sqlx::query_scalar("SELECT count(*) FROM token_replay_state WHERE namespace = $1")
            .bind(NAMESPACE_APP_SIGNIN)
            .fetch_one(&other)
            .await
            .expect("app sign-in ledger rows");
    assert_eq!(rows, 1, "the winning redemption wrote one durable row");
}

#[tokio::test]
async fn signin_replay_survives_restart_and_replica_failover() {
    let Some((_pg, fresh, _pool)) = start("app-ha-restart").await else {
        return;
    };
    let other = second_pool(&fresh).await;
    let root = [32_u8; 32];
    let user = Uuid::new_v4();

    // Mint on one process, then discard its ring and pool to model restart.
    let replica_a = second_pool(&fresh).await;
    let ring_a = AppTokenRing::from_root(&root, 1);
    let restart_token = mint_signin(&ring_a, user, REQUEST_A);
    drop(ring_a);
    drop(replica_a);

    let restarted_ring = AppTokenRing::from_root(&root, 1);
    let restarted_pool = second_pool(&fresh).await;
    assert!(
        verify(
            &restarted_ring,
            &restarted_pool,
            &restart_token,
            user,
            REQUEST_A
        )
        .await
        .is_ok(),
        "the restarted replica verifies the same root-derived key"
    );
    assert_eq!(
        verify(
            &AppTokenRing::from_root(&root, 1),
            &other,
            &restart_token,
            user,
            REQUEST_A
        )
        .await,
        Err(AppTokenError::Replayed),
        "the durable claim survives the restart"
    );

    // A different replica can redeem a fresh handoff; a later failover/replay
    // cannot redeem it again.
    let failover_ring = AppTokenRing::from_root(&root, 1);
    let failover_token = mint_signin(&failover_ring, user, REQUEST_B);
    assert!(
        verify(&failover_ring, &other, &failover_token, user, REQUEST_B)
            .await
            .is_ok()
    );
    assert_eq!(
        verify(
            &restarted_ring,
            &restarted_pool,
            &failover_token,
            user,
            REQUEST_B
        )
        .await,
        Err(AppTokenError::Replayed)
    );
}

#[tokio::test]
async fn app_key_rotation_has_grace_and_stale_replicas_converge() {
    let Some((_pg, fresh, pool)) = start("app-ha-rotation").await else {
        return;
    };
    let other = second_pool(&fresh).await;
    let root = [33_u8; 32];
    let seeded: i64 =
        sqlx::query_scalar("SELECT epoch FROM coordination_state WHERE key = 'app_keys'")
            .fetch_one(&pool)
            .await
            .expect("0048 seeds app_keys");
    assert_eq!(seeded, 1, "migration seeds the initial app-key epoch");
    assert_eq!(current_epoch(&pool).await.expect("initial epoch"), 1);
    let ring_a = AppTokenRing::from_root(&root, 1);
    let ring_b = AppTokenRing::from_root(&root, 1);
    let stale = AppTokenRing::from_root(&root, 1);
    spawn_rotation_listener(pool.clone(), root, ring_a.clone())
        .await
        .expect("listener A");
    spawn_rotation_listener(other.clone(), root, ring_b.clone())
        .await
        .expect("listener B");
    spawn_rotation_listener(other.clone(), root, stale.clone())
        .await
        .expect("listener stale");

    let user = Uuid::new_v4();
    let old_grant = ring_a
        .mint_grant(ISSUER, user, HOST_A, chrono::Utc::now(), APP_TOKEN_TTL)
        .expect("old grant");
    let old_signin = mint_signin(&ring_a, user, REQUEST_A);
    let old_kid = ring_a.current_kid();
    let bump: i64 = sqlx::query_scalar("SELECT bump_coordination_state('app_keys', $1)")
        .bind(APP_KEYS_CHANNEL)
        .fetch_one(&other)
        .await
        .expect("rotate from another replica");
    assert_eq!(bump, 2);
    wait_until("all replicas adopt epoch 2", || async {
        ring_a.epoch() == 2 && ring_b.epoch() == 2 && stale.epoch() == 2
    })
    .await;
    assert_eq!(ring_a.jwks(), ring_b.jwks(), "consistent rotated JWKS");
    assert_eq!(ring_a.jwks().keys.len(), 2, "current + grace");
    assert!(
        verify_app_grant(
            &old_grant,
            &ring_b.jwks(),
            Some(ISSUER),
            Some(user),
            Some(HOST_A),
            chrono::Utc::now(),
        )
        .is_ok(),
        "the outgoing key verifies old grants during grace"
    );
    assert!(
        verify(&ring_b, &other, &old_signin, user, REQUEST_A)
            .await
            .is_ok(),
        "the outgoing key verifies unredeemed sign-ins during grace"
    );
    let fresh_grant = ring_a
        .mint_grant(ISSUER, user, HOST_A, chrono::Utc::now(), APP_TOKEN_TTL)
        .expect("fresh grant");
    assert!(
        verify_app_grant(
            &fresh_grant,
            &ring_b.jwks(),
            Some(ISSUER),
            Some(user),
            Some(HOST_A),
            chrono::Utc::now(),
        )
        .is_ok()
    );
    assert_ne!(ring_a.current_kid(), old_kid);

    adopt_epoch(&stale, &root, 1);
    assert_eq!(stale.epoch(), 2, "a stale notification cannot roll back");
}

#[tokio::test]
async fn jti_pressure_never_reopens_a_claimed_signin() {
    let Some((_pg, fresh, pool)) = start("app-ha-pressure").await else {
        return;
    };
    let other = second_pool(&fresh).await;
    let root = [34_u8; 32];
    let ring_a = AppTokenRing::from_root(&root, 1);
    let ring_b = AppTokenRing::from_root(&root, 1);
    let user = Uuid::new_v4();
    let first = mint_signin(&ring_a, user, REQUEST_A);
    assert!(
        verify(&ring_a, &pool, &first, user, REQUEST_A)
            .await
            .is_ok()
    );

    // Exceed the old local set's capacity with distinct durable claims.
    for index in 0..32_u64 {
        let request = format!("pressure-{index}");
        let token = mint_signin(&ring_b, user, &request);
        let (ring, pool) = if index % 2 == 0 {
            (&ring_a, &pool)
        } else {
            (&ring_b, &other)
        };
        assert!(verify(ring, pool, &token, user, &request).await.is_ok());
    }
    assert_eq!(
        verify(&ring_b, &other, &first, user, REQUEST_A).await,
        Err(AppTokenError::Replayed),
        "pressure cannot clear the durable first claim"
    );
    let local = AppJtiSet::new(1);
    assert!(local.accept("one"));
    assert!(!local.accept("two"), "local pressure also fails closed");
    assert!(!local.accept("one"));
}

#[tokio::test]
async fn ledger_outage_fails_closed_without_consuming_the_handoff() {
    let Some((_pg, fresh, pool)) = start("app-ha-ledger-outage").await else {
        return;
    };
    let other = second_pool(&fresh).await;
    let root = [36_u8; 32];
    let ring = AppTokenRing::from_root(&root, 1);
    let user = Uuid::new_v4();
    let token = mint_signin(&ring, user, REQUEST_A);
    other.close().await;
    assert_eq!(
        verify(&ring, &other, &token, user, REQUEST_A).await,
        Err(AppTokenError::LedgerUnavailable),
        "ledger failure must not fall back to local acceptance"
    );
    assert!(
        verify(&ring, &pool, &token, user, REQUEST_A).await.is_ok(),
        "the failed claim did not consume the valid handoff"
    );
    let replay_pool = second_pool(&fresh).await;
    assert_eq!(
        verify(&ring, &replay_pool, &token, user, REQUEST_A).await,
        Err(AppTokenError::Replayed)
    );
}

#[tokio::test]
async fn cross_identity_and_tenant_attempts_do_not_consume_valid_handoffs() {
    let Some((_pg, fresh, pool)) = start("app-ha-identity").await else {
        return;
    };
    let other = second_pool(&fresh).await;
    let root = [35_u8; 32];
    let ring_a = AppTokenRing::from_root(&root, 1);
    let ring_b = AppTokenRing::from_root(&root, 1);
    let user_a = Uuid::new_v4();
    let user_b = Uuid::new_v4();
    let token = mint_signin(&ring_a, user_a, REQUEST_A);

    assert_eq!(
        verify(&ring_a, &pool, &token, user_b, REQUEST_A).await,
        Err(AppTokenError::BadSubject)
    );
    assert_eq!(
        verify(&ring_a, &pool, &token, user_a, REQUEST_B).await,
        Err(AppTokenError::BadRequest)
    );
    // Both failed attempts happen before the atomic claim.
    assert!(
        verify(&ring_b, &other, &token, user_a, REQUEST_A)
            .await
            .is_ok(),
        "the valid same-identity handoff still works on another replica"
    );
    assert_eq!(
        verify(&ring_a, &pool, &token, user_a, REQUEST_A).await,
        Err(AppTokenError::Replayed)
    );

    let grant = ring_a
        .mint_grant(ISSUER, user_a, HOST_A, chrono::Utc::now(), APP_TOKEN_TTL)
        .expect("grant");
    assert_eq!(
        verify_app_grant(
            &grant,
            &ring_b.jwks(),
            Some(ISSUER),
            Some(user_a),
            Some(HOST_B),
            chrono::Utc::now(),
        ),
        Err(AppTokenError::BadHost)
    );
    assert!(
        verify_app_grant(
            &grant,
            &ring_b.jwks(),
            Some(ISSUER),
            Some(user_a),
            Some(HOST_A),
            chrono::Utc::now(),
        )
        .is_ok()
    );
}
