//! Idle-bound enforcement through [`connect`] against a real Postgres.
//!
//! Skips cleanly when Docker/Postgres is explicitly unavailable outside CI
//! (same convention as the migration suite): the container start is the only
//! skippable step, everything after it is a hard failure.

use std::time::{Duration, Instant};

use libredev_db::testutil::TestPg;
use libredev_db::{PoolConfig, connect};

#[tokio::test]
async fn connect_enforces_max_idle_connections() {
    let Some(pg) = TestPg::start_or_skip()
        .await
        .expect("classify test Postgres availability")
    else {
        return;
    };
    let fresh = pg.fresh_db("idlecap").await.unwrap();

    let mut config = PoolConfig::new(fresh.url.clone());
    config.max_connections = 6;
    // Explicit zero floor: SQLx's maintenance task must not refill what the
    // reaper closes (the production path clamps a positive floor instead).
    config.min_connections = 0;
    config.max_idle_connections = Some(2);
    config.idle_reap_interval = Duration::from_millis(50);
    // Keep the SQLx idle timeout out of the picture: without the reaper the
    // burst below would sit fully idle for this long (and the assertion
    // would fail, which is exactly the pre-lane behavior).
    config.idle_timeout = Duration::from_secs(600);

    let pool = connect(config).await.expect("connect with an idle bound");

    // A burst of returned connections leaves six idle connections — well
    // above the bound of two.
    let mut connections = Vec::new();
    for _ in 0..6 {
        connections.push(pool.acquire().await.expect("acquire"));
    }
    for conn in connections {
        drop(conn); // each returns to the pool as an idle connection
    }
    let settle = Instant::now() + Duration::from_secs(5);
    while pool.num_idle() < 6 && Instant::now() < settle {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(
        pool.num_idle(),
        6,
        "the burst should be fully idle at release"
    );

    // The reaper trims back to the bound and then stops: it never closes
    // below it, and the server-side count follows (detached closes really
    // terminate the connections).
    let deadline = Instant::now() + Duration::from_secs(20);
    while pool.num_idle() > 2 && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        pool.num_idle() <= 2,
        "idle count {} must converge to the bound of 2",
        pool.num_idle()
    );

    // Held steady at the bound across several ticks (no over-reaping).
    let steady = Instant::now() + Duration::from_millis(500);
    while Instant::now() < steady {
        assert!(pool.num_idle() <= 2);
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // The pool is usable after reaping, and the reaper exits on close.
    let one = sqlx::query_scalar::<_, i64>("SELECT 1")
        .fetch_one(&pool)
        .await
        .expect("pool is usable after reaping");
    assert_eq!(one, 1);
    pool.close().await;
    assert!(pool.is_closed());
}

#[tokio::test]
async fn unconfigured_bound_keeps_the_pre_lane_surface() {
    let Some(pg) = TestPg::start_or_skip()
        .await
        .expect("classify test Postgres availability")
    else {
        return;
    };
    let fresh = pg.fresh_db("idleoff").await.unwrap();

    // `PoolConfig::new` default: no bound, therefore no reaper and idle
    // connections linger until the (long) idle timeout, exactly as before.
    let mut config = PoolConfig::new(fresh.url.clone());
    config.max_connections = 6;
    config.min_connections = 0;
    config.idle_timeout = Duration::from_secs(600);
    assert_eq!(config.max_idle_connections, None);

    let pool = connect(config).await.expect("connect without a bound");
    let mut connections = Vec::new();
    for _ in 0..6 {
        connections.push(pool.acquire().await.expect("acquire"));
    }
    drop(connections);
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        pool.num_idle(),
        6,
        "an unbound pool must keep every returned connection idle"
    );
    pool.close().await;
}
