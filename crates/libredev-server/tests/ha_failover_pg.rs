//! Real-Postgres tests for the HA control-plane coordination lane:
//! session-lock leader election (`libredev_server::ha::leader`), its durable
//! fenced registry (`coordination_leaders`, migration 0039), and the
//! shared mesh peer store (`mesh_peers` via `ha::peers::PgPeerStore`).
//!
//! Failover is exercised the way production loses leaders - shutdown, handle
//! drop, and connection death - never by sleeping out spec windows. The
//! election poll is shortened per test; correctness never depends on the
//! poll length.
//!
//! KNOWN TRAP: `TestPg` drop reaps its container; every helper keeps the
//! handle alive for the duration of the test.

#![allow(clippy::pedantic)]

use std::sync::{Arc, Mutex};
use std::time::Duration;

use libredev_db::coord::LockSection;
use libredev_db::testutil::{FreshDb, TestPg};
use libredev_mesh::identity::PublicKey;
use libredev_mesh::store::{PeerRecord, PeerStore};
use libredev_mesh::transport::TransportKind;
use libredev_server::ha::leader::{LeaderHandle, TermChange, recorded_leader};
use libredev_server::ha::peers::PgPeerStore;
use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;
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

/// A leadership sink that records each term transition in a shared log.
fn sink() -> (Arc<Mutex<Vec<Option<i64>>>>, TermChange) {
    let log = Arc::new(Mutex::new(Vec::new()));
    let change = {
        let log = Arc::clone(&log);
        Arc::new(move |term: Option<i64>| {
            let log = Arc::clone(&log);
            Box::pin(async move {
                log.lock().expect("term log").push(term);
            }) as std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>
        })
    };
    (log, change)
}

async fn wait_until<F, Fut>(what: &str, mut probe: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    for _ in 0..200 {
        if probe().await {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("condition never held: {what}");
}

async fn wait_leader(handle: &LeaderHandle) -> i64 {
    let held = || {
        let handle = handle.clone();
        async move { handle.is_leader() }
    };
    wait_until("handle became leader", held).await;
    let token = handle.fencing_token();
    assert!(token >= 1, "terms carry a positive fencing token");
    token
}

async fn section_free(pool: &PgPool, key: i64) -> bool {
    let won: bool = sqlx::query_scalar("SELECT pg_try_advisory_lock($1)")
        .bind(key)
        .fetch_one(pool)
        .await
        .expect("lock probe");
    if won {
        let _ = sqlx::query("SELECT pg_advisory_unlock($1)")
            .bind(key)
            .execute(pool)
            .await;
    }
    won
}

/// Two candidates, one section: exactly one leads; the durable row names
/// the holder; on graceful shutdown the row is marked released and the
/// surviving candidate takes over with a STRICTLY HIGHER fencing token -
/// the property guarded writers use to reject the stale ex-leader.
#[tokio::test]
async fn election_is_exclusive_and_fencing_increments_across_terms() {
    let Some((_pg, fresh, pool)) = start("ha_elect").await else {
        return;
    };
    let other = second_pool(&fresh).await;
    let section = LockSection::MeshCoordinatorLeader;
    let (log_a, change_a) = sink();
    let (log_b, change_b) = sink();

    let a = LeaderHandle::spawn(
        pool.clone(),
        section,
        Uuid::now_v7(),
        Duration::from_millis(50),
        change_a,
    );
    let b = LeaderHandle::spawn(
        other.clone(),
        section,
        Uuid::now_v7(),
        Duration::from_millis(50),
        change_b,
    );

    let token_a = wait_leader(&a).await;
    tokio::time::sleep(Duration::from_millis(250)).await;
    assert!(a.is_leader(), "A still holds the section");
    assert!(!b.is_leader(), "B never shares the section");
    assert_eq!(*log_a.lock().expect("log"), vec![Some(token_a)]);
    assert!(log_b.lock().expect("log").is_empty(), "B announced nothing");

    let row = recorded_leader(&pool, section)
        .await
        .expect("registry read")
        .expect("row exists after a win");
    assert_eq!(row.fencing_token, token_a);
    assert!(row.released_at.is_none());

    a.shutdown().await;
    wait_until("A stepped down", || async { !a.is_leader() }).await;
    assert_eq!(
        *log_a.lock().expect("log"),
        vec![Some(token_a), None],
        "loss is announced"
    );

    let released = recorded_leader(&pool, section)
        .await
        .expect("registry read")
        .expect("row persists");
    assert!(
        released.released_at.is_some(),
        "graceful release is durable"
    );

    let token_b = wait_leader(&b).await;
    assert!(token_b > token_a, "the next term fences the previous out");
    let row = recorded_leader(&pool, section)
        .await
        .expect("registry read")
        .expect("row exists");
    assert_eq!(row.fencing_token, token_b);
    assert!(row.released_at.is_none(), "the live term is un-released");

    b.shutdown().await;
}

/// Crash semantics: a session advisory lock dies with its connection, so a
/// holder that vanishes without releasing never strands the section. This
/// is the exact property the election relies on for partition/crash
/// failover without lease timeouts.
#[tokio::test]
async fn a_dead_holder_releases_the_session_lock() {
    let Some((_pg, fresh, pool)) = start("ha_crash_lock").await else {
        return;
    };
    let fresh_url = fresh.url.clone();
    let section = LockSection::Leader("crash-probe");
    let key = section.key();

    let crashed_pool = PgPoolOptions::new()
        .max_connections(1)
        .connect(&fresh_url)
        .await
        .expect("crashing replica pool");
    let mut crashed = crashed_pool.acquire().await.expect("dedicated connection");
    let held: bool = sqlx::query_scalar("SELECT pg_try_advisory_lock($1)")
        .bind(key)
        .fetch_one(&mut *crashed)
        .await
        .expect("session lock");
    assert!(held, "the crashing holder wins while alive");
    assert!(
        !section_free(&pool, key).await,
        "the section is contended while the holder lives"
    );

    drop(crashed); // the "crash": backend dies, the lock must die with it
    drop(crashed_pool);

    wait_until("section winnable after the crash", || {
        section_free(&pool, key)
    })
    .await;
}

/// A dropped election handle stops probing and its lock connection closes,
/// so nothing lingers on the database when a deployment tears the runtime
/// down.
#[tokio::test]
async fn dropping_the_last_handle_ends_the_term() {
    let Some((_pg, _fresh, pool)) = start("ha_drop").await else {
        return;
    };
    let section = LockSection::Leader("drop-probe");
    let (_log, change) = sink();
    let handle = LeaderHandle::spawn(
        pool.clone(),
        section,
        Uuid::now_v7(),
        Duration::from_millis(50),
        change,
    );
    wait_leader(&handle).await;
    assert!(
        !section_free(&pool, section.key()).await,
        "held while alive"
    );
    drop(handle);
    wait_until("session lock gone after drop", || {
        section_free(&pool, section.key())
    })
    .await;
}

/// Shared peer store (the failover rehydrate property): peers written
/// through one "replica" are visible to a second store instance - both the
/// rows a late-connecting leader hydrates and the notify-fed mirror of a
/// live follower, including removals.
#[tokio::test]
async fn mesh_peer_store_is_shared_across_replicas() {
    let Some((_pg, fresh, pool)) = start("ha_peers").await else {
        return;
    };
    let other = second_pool(&fresh).await;
    let leader_store = PgPeerStore::connect(pool.clone())
        .await
        .expect("leader store");
    let follower_store = PgPeerStore::connect(other.clone())
        .await
        .expect("follower store");

    let node_a = Uuid::now_v7();
    let mut events = follower_store.subscribe();
    leader_store.put(sample_record(node_a, 11)).await;

    // Live follower mirror via the notify hop.
    let event = tokio::time::timeout(Duration::from_secs(10), events.recv())
        .await
        .expect("put notify arrives")
        .expect("channel alive");
    assert_eq!(event.node_id, node_a);
    let record = event.record.expect("put carries the record");
    assert_eq!(record.public_key.as_bytes(), &[11u8; 32]);
    assert_eq!(record.endpoints.len(), 1);
    assert_eq!(record.last_seen_unix, 1_700_000_000);

    wait_until("follower mirror is populated", || async {
        follower_store.get(node_a).await.is_some()
    })
    .await;

    // A store instance created after the write rehydrates from the durable
    // rows - the failover path (new leader, empty process).
    let rehydrated = PgPeerStore::connect(other.clone())
        .await
        .expect("rehydrating store");
    let records = rehydrated.list().await;
    assert_eq!(records.len(), 1, "the durable set rehydrates");
    assert_eq!(records[0].node_id, node_a);

    // Removal propagates the same way. The mirror is at-least-once (a
    // listener reconnect resyncs and can re-publish a live peer), so drain
    // until the removal event arrives rather than assuming strict pairing.
    leader_store.remove(node_a).await;
    let mut removal = None;
    for _ in 0..8 {
        let Ok(Ok(event)) = tokio::time::timeout(Duration::from_secs(2), events.recv()).await
        else {
            break;
        };
        assert_eq!(event.node_id, node_a, "only our peer moves this channel");
        if event.record.is_none() {
            removal = Some(event);
            break;
        }
    }
    let event = removal.expect("removal notify arrives");
    assert!(event.record.is_none(), "removals carry no record");
    wait_until("leader mirror dropped the peer", || async {
        leader_store.get(node_a).await.is_none() && follower_store.get(node_a).await.is_none()
    })
    .await;
}

fn sample_record(node_id: Uuid, key_byte: u8) -> PeerRecord {
    PeerRecord {
        node_id,
        public_key: PublicKey([key_byte; 32]),
        ula: libredev_mesh::ula::ula_from_uuid(node_id),
        endpoints: vec!["203.0.113.7:41702".parse().expect("addr")],
        transport: TransportKind::Direct,
        last_seen_unix: 1_700_000_000,
    }
}

/// The `mesh_peer_state` rows are durable by construction: they survive closing
/// every store instance (process death) and reappear for the next connect.
#[tokio::test]
async fn peer_rows_survive_every_store_dying() {
    let Some((_pg, _fresh, pool)) = start("ha_peers_durable").await else {
        return;
    };
    let node = Uuid::now_v7();
    {
        let store = PgPeerStore::connect(pool.clone()).await.expect("store");
        store
            .put(PeerRecord {
                transport: TransportKind::Relay,
                last_seen_unix: 1,
                ..sample_record(node, 5)
            })
            .await;
    }
    let reopened = PgPeerStore::connect(pool).await.expect("reopen");
    let records = reopened.list().await;
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].transport, TransportKind::Relay);
    drop(reopened);
}

/// Migration 0039 landed its durable material: seeded epochs and the bump
/// function's monotonic, transactional semantics (a rolled-back bump
/// advances nothing).
#[tokio::test]
async fn migration_0039_seeds_the_coordination_material() {
    let Some((_pg, _fresh, pool)) = start("ha_0039").await else {
        return;
    };
    let keys: Vec<String> = sqlx::query_scalar(
        "SELECT key FROM coordination_state WHERE key IN ('role_cache','dial_keys') ORDER BY key",
    )
    .fetch_all(&pool)
    .await
    .expect("seed read");
    assert_eq!(keys, vec!["dial_keys", "role_cache"]);

    let first: i64 = sqlx::query_scalar("SELECT bump_coordination_state('dial_keys', '')")
        .fetch_one(&pool)
        .await
        .expect("bump");
    let second: i64 = sqlx::query_scalar("SELECT bump_coordination_state('dial_keys', '')")
        .fetch_one(&pool)
        .await
        .expect("bump 2");
    assert_eq!(second, first + 1, "bumps are +1 monotonic");

    let before: i64 =
        sqlx::query_scalar("SELECT epoch FROM coordination_state WHERE key = 'dial_keys'")
            .fetch_one(&pool)
            .await
            .expect("epoch");
    {
        let mut tx = pool.begin().await.expect("tx");
        let value: i64 = sqlx::query_scalar("SELECT bump_coordination_state('dial_keys', '')")
            .fetch_one(&mut *tx)
            .await
            .expect("bump in tx");
        assert!(value > before, "the bump is visible inside its tx");
        tx.rollback().await.expect("rollback");
    }
    let after: i64 =
        sqlx::query_scalar("SELECT epoch FROM coordination_state WHERE key = 'dial_keys'")
            .fetch_one(&pool)
            .await
            .expect("epoch");
    assert_eq!(after, before, "a rolled-back bump advances nothing");
}

/// The 0039 down mirror (mirrored from the file's Down comment; the runner
/// is forward-only) drops exactly the 0039 material - and a re-run of the
/// runner after the rollback reinstalls 0039 cleanly. If the mirror ever
/// drifts from the forward file this test fails on the re-apply.
#[tokio::test]
async fn migration_0039_down_mirror_rolls_back_and_reapplies() {
    const DOWN_0039: &[&str] = &[
        "DROP TRIGGER IF EXISTS group_members_role_cache_touch ON group_members;",
        "DROP TRIGGER IF EXISTS organization_members_role_cache_touch ON organization_members;",
        "DROP TRIGGER IF EXISTS role_grants_role_cache_touch ON role_grants;",
        "DROP TRIGGER IF EXISTS role_assignments_role_cache_touch ON role_assignments;",
        "DROP TRIGGER IF EXISTS roles_role_cache_touch ON roles;",
        "DROP FUNCTION IF EXISTS role_cache_epoch_touch();",
        "DROP FUNCTION IF EXISTS bump_coordination_state(text, text);",
        "DROP INDEX IF EXISTS token_replay_state_expires_idx;",
        "DROP INDEX IF EXISTS mesh_peer_state_last_seen_idx;",
        "DROP TABLE IF EXISTS mesh_peer_state;",
        "DROP TABLE IF EXISTS token_replay_state;",
        "DROP TABLE IF EXISTS coordination_leaders;",
        "DROP TABLE IF EXISTS coordination_state;",
    ];
    let Some((_pg, _fresh, pool)) = start("ha_0039_down").await else {
        return;
    };
    for statement in DOWN_0039 {
        sqlx::raw_sql(*statement)
            .execute(&pool)
            .await
            .unwrap_or_else(|error| panic!("down statement failed: {statement}: {error}"));
    }
    let tables: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM pg_tables WHERE tablename IN
         ('coordination_state','coordination_leaders','token_replay_state','mesh_peer_state')",
    )
    .fetch_one(&pool)
    .await
    .expect("table probe");
    assert_eq!(tables, 0, "every 0039 table is gone");
    let triggers: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM pg_trigger WHERE tgname LIKE '%_role_cache_touch'",
    )
    .fetch_one(&pool)
    .await
    .expect("trigger probe");
    assert_eq!(triggers, 0, "every role-cache trigger is gone");
    let functions: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM pg_proc WHERE proname IN
         ('bump_coordination_state','role_cache_epoch_touch')",
    )
    .fetch_one(&pool)
    .await
    .expect("function probe");
    assert_eq!(functions, 0, "both 0039 functions are gone");

    // Re-apply: the runner records 0039 as applied, so a clean reinstall
    // needs the version un-recorded first (what a manual revert + upgrade
    // cycle looks like in practice).
    sqlx::query("DELETE FROM schema_migrations WHERE version = '0039_ha_control_plane'")
        .execute(&pool)
        .await
        .expect("un-record 0039");
    let migrations = libredev_db::bundled_migrations().expect("bundled migrations");
    let reapplied = libredev_db::migrate(&pool, &migrations, libredev_db::MigrateDirection::Up)
        .await
        .expect("0039 reapplies after the mirrored rollback");
    assert!(
        reapplied.applied.contains(&"0039_ha_control_plane".into()),
        "the runner reinstalls 0039: {:?}",
        reapplied.applied
    );
    let seeds: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM coordination_state WHERE key IN ('role_cache','dial_keys')",
    )
    .fetch_one(&pool)
    .await
    .expect("seed probe");
    assert_eq!(seeds, 2, "the rollback/reinstall cycle restores the seeds");
}
