//! Real-PostgreSQL contracts for the opt-in metrics collectors
//! (`reports/metrics-collection-switches.md`): the stat collectors export
//! exactly the seeded ground truth through the shipped `DbProjection`
//! (same projections as `GET /api/v1/deployment/stats`), the workspace
//! usage export stays cardinality-capped with exact totals via the SQL
//! overflow fold, and `collect_db_queries` refuses explicitly — loudly at
//! the probe, per-refresh via the failure counter — when
//! `pg_stat_statements` is absent (the case for this test container).
//!
//! Run with: `cargo test -p libredev-server --test metrics_collectors_pg`

#![allow(clippy::pedantic)]

use libredev_config::MetricsConfig;
use libredev_db::{FreshDb, MigrateDirection, TestPg, bundled_migrations, migrate};
use libredev_server::{
    metrics::collectors::{
        COLLECTOR_AGENT_STATS, COLLECTOR_WORKSPACE_STATS, CollectorError, CollectorSources,
        MetricsCollectors, OVERFLOW_LABEL, probe_db_queries_source,
    },
    middleware::Metrics,
};
use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;
use uuid::Uuid;

struct Fixture {
    /// The Postgres container; `FreshDb` carries only URLs, so dropping this
    /// would kill the database out from under the still-open pool.
    _pg: TestPg,
    fresh: FreshDb,
    pool: PgPool,
}

impl Fixture {
    async fn start(tag: &str) -> Option<Self> {
        let Some(pg) = TestPg::start_or_skip()
            .await
            .expect("classify test Postgres availability")
        else {
            eprintln!("SKIP metrics-collectors/{tag}: Postgres is unavailable");
            return None;
        };
        let fresh = pg.fresh_db(tag).await.expect("fresh database");
        let pool = PgPoolOptions::new()
            .max_connections(6)
            .connect(&fresh.url)
            .await
            .expect("connect pool");
        let migrations = bundled_migrations().expect("load migrations");
        let outcome = migrate(&pool, &migrations, MigrateDirection::Up)
            .await
            .expect("migrate");
        assert_eq!(outcome.applied.len(), migrations.len());
        Some(Self {
            _pg: pg,
            fresh,
            pool,
        })
    }

    async fn finish(self) {
        self.pool.close().await;
        self.fresh.destroy().await.expect("drop test database");
    }
}

/// One single-label series of one family from a text exposition.
fn exposition_value(render: &str, family: &str, label: &str) -> Option<f64> {
    let prefix = format!("{family}{{{label}}} ");
    render
        .lines()
        .find_map(|line| line.strip_prefix(&prefix))
        .map(|value| value.trim().parse().expect("numeric sample"))
}

/// All `(label, value)` pairs of a single-label family (data lines only).
fn exposition_series(render: &str, family: &str) -> Vec<(String, f64)> {
    let prefix = format!("{family}{{");
    render
        .lines()
        .filter_map(|line| {
            let rest = line.strip_prefix(&prefix)?;
            let (label, value) = rest.split_once("} ")?;
            let label = label.rsplit('"').nth(1).unwrap_or(label);
            Some((label.to_owned(), value.trim().parse().expect("numeric sample")))
        })
        .collect()
}

fn stats_config() -> MetricsConfig {
    MetricsConfig {
        collect_agent_stats: true,
        collect_workspace_stats: true,
        refresh_interval: std::time::Duration::from_secs(60),
        ..MetricsConfig::default()
    }
}

/// Seeded ground truth: five connection-log rows (four in-window across two
/// methods, one out-of-window), five latency samples plus the `-1` unknown
/// sentinel carrying one app-session gauge, and three `usage_rollups`
/// rows (all under the export cap, so each keeps its own series).
#[tokio::test]
async fn stat_collectors_export_exactly_the_seeded_projection_ground_truth() {
    let Some(fixture) = Fixture::start("ground-truth").await else {
        return;
    };
    let pool = &fixture.pool;

    let org = Uuid::now_v7();
    let user = Uuid::now_v7();
    for (method, seconds_ago) in [
        ("ssh", 60i64),
        ("ssh", 120),
        ("ssh", 180),
        ("tunnel", 90),
        // Out-of-window: older than the 15-minute projection window.
        ("ssh", 3_600),
    ] {
        sqlx::query(
            "INSERT INTO connection_logs (organization_id, workspace_id, user_id, method, connect_time) \
             VALUES ($1, $2, $3, $4, now() - make_interval(secs => $5))",
        )
        .bind(org)
        .bind(Uuid::now_v7())
        .bind(user)
        .bind(method)
        .bind(seconds_ago)
        .execute(pool)
        .await
        .expect("seed connection log");
    }
    let agent = Uuid::now_v7();
    let template = Uuid::now_v7();
    let stats_workspace = Uuid::now_v7();
    for latency_ms in [10.0f32, 20.0, 50.0, 80.0, 90.0] {
        sqlx::query(
            "INSERT INTO agent_stats (user_id, agent_id, workspace_id, template_id, latency_ms) \
             VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(user)
        .bind(agent)
        .bind(stats_workspace)
        .bind(template)
        .bind(latency_ms)
        .execute(pool)
        .await
        .expect("seed agent stats");
    }
    // Unknown-latency sentinel (DDL comment: `-1` is never a sample) and a
    // latest-report row carrying one validated app-session gauge.
    sqlx::query(
        "INSERT INTO agent_stats \
             (user_id, agent_id, workspace_id, template_id, latency_ms, apps_session_count) \
         VALUES ($1, $2, $3, $4, -1, '{\"10.0.0.7:3000\": 3}'::jsonb)",
    )
    .bind(user)
    .bind(agent)
    .bind(stats_workspace)
    .bind(template)
    .execute(pool)
    .await
    .expect("seed app session report");
    let hot = Uuid::now_v7();
    let tail_one = Uuid::now_v7();
    let tail_two = Uuid::now_v7();
    for (workspace, active_ms, pings) in [(hot, 9_000i64, 9i64), (tail_one, 1_000, 5), (tail_two, 1_100, 16)] {
        sqlx::query(
            "INSERT INTO usage_rollups (workspace_id, day, active_ms, ping_count) \
             VALUES ($1, CURRENT_DATE, $2, $3)",
        )
        .bind(workspace)
        .bind(active_ms)
        .bind(pings)
        .execute(pool)
        .await
        .expect("seed usage rollup");
    }

    let handle = Metrics::default().into_handle();
    let collectors = MetricsCollectors::install(
        &handle,
        &stats_config(),
        CollectorSources::new(Some(pool.clone())),
    )
    .expect("install against the real pool")
    .expect("switches enabled");
    collectors.refresh_all().await;
    let render = handle.render();

    // Agent gauges equal the seeded window: three in-window ssh, one
    // tunnel, the hour-old ssh row excluded; percentile_cont(0.5/0.95)
    // over the five non-negative samples; one app gauge.
    assert_eq!(exposition_value(&render, "libredev_agent_connection_count", "method=\"ssh\""), Some(3.0));
    assert_eq!(exposition_value(&render, "libredev_agent_connection_count", "method=\"tunnel\""), Some(1.0));
    assert_eq!(
        exposition_series(&render, "libredev_agent_connection_count").len(),
        2,
        "exactly the methods in the window: {render}"
    );
    assert_eq!(
        exposition_value(&render, "libredev_agent_connection_latency_ms", "quantile=\"p50\""),
        Some(50.0)
    );
    // PERCENTILE_CONT interpolates: over [10,20,50,80,90] the 0.95 point is
    // 80 + 0.8*(90-80); assert the interpolation, not an exact float.
    let p95 = exposition_value(&render, "libredev_agent_connection_latency_ms", "quantile=\"p95\"")
        .expect("p95 present");
    assert!((87.9..=88.1).contains(&p95), "interpolated p95: {p95}");
    assert_eq!(
        exposition_value(&render, "libredev_agent_app_session_count", "app=\"10.0.0.7:3000\""),
        Some(3.0)
    );

    // Workspace statuses: the deployment projection's full fixed
    // vocabulary, exported at zero (no workspaces were seeded).
    for status in [
        "pending",
        "starting",
        "running",
        "stopping",
        "stopped",
        "deleting",
        "deleted",
        "failed",
        "canceling",
        "canceled",
    ] {
        assert_eq!(
            exposition_value(&render, "libredev_workspace_count", &format!("status=\"{status}\"")),
            Some(0.0),
            "status vocabulary member {status}"
        );
    }

    // Usage: below the 256-workspace cap every workspace keeps its own
    // series (no fold), values exactly as rolled up. The >cap fold is the
    // dedicated cap test below.
    for (workspace, active_ms, pings) in
        [(hot, 9_000.0f64, 9.0f64), (tail_one, 1_000.0, 5.0), (tail_two, 1_100.0, 16.0)]
    {
        assert_eq!(
            exposition_value(
                &render,
                "libredev_workspace_usage_active_ms",
                &format!("workspace=\"{workspace}\"")
            ),
            Some(active_ms),
            "rolled-up active_ms for {workspace}"
        );
        assert_eq!(
            exposition_value(
                &render,
                "libredev_workspace_usage_pings",
                &format!("workspace=\"{workspace}\"")
            ),
            Some(pings),
            "rolled-up pings for {workspace}"
        );
    }
    assert!(
        !render.contains(&format!("workspace=\"{OVERFLOW_LABEL}\"")),
        "under the cap there is nothing to fold"
    );

    // Cadence rendered, heartbeat only for the enabled collectors, and a
    // clean refresh fabricated no failure series.
    assert_eq!(
        exposition_value(
            &render,
            "libredev_metrics_collector_refresh_interval_seconds",
            &format!("collector=\"{COLLECTOR_AGENT_STATS}\"")
        ),
        Some(60.0)
    );
    let heartbeats = exposition_series(
        &render,
        "libredev_metrics_collector_last_refresh_timestamp_seconds",
    );
    let labels: Vec<&str> = heartbeats.iter().map(|(label, _)| label.as_str()).collect();
    assert_eq!(labels, vec![COLLECTOR_AGENT_STATS, COLLECTOR_WORKSPACE_STATS]);
    assert!(
        heartbeats.iter().all(|(_, value)| *value > 1_700_000_000.0),
        "freshness is a real unix stamp"
    );
    assert!(!render.contains("libredev_metrics_collector_refresh_failures_total"));

    drop(collectors);
    drop(handle);
    fixture.finish().await;
}

/// The loud refusal path: with the extension absent, the boot probe
/// refuses `collect_db_queries` explicitly, and — if a caller installs
/// anyway — refreshes fail visibly (failure counter, no freshness stamp,
/// no fabricated digest series) instead of exporting silence.
#[tokio::test]
async fn db_queries_refuse_explicitly_without_pg_stat_statements() {
    let Some(fixture) = Fixture::start("no-extension").await else {
        return;
    };
    let error = probe_db_queries_source(&fixture.pool)
        .await
        .expect_err("the test container has no pg_stat_statements");
    assert!(matches!(error, CollectorError::DbSourceUnavailable(_)));
    assert!(
        error.to_string().contains("pg_stat_statements"),
        "the refusal names the missing extension: {error}"
    );

    let handle = Metrics::default().into_handle();
    let config = MetricsConfig {
        collect_db_queries: true,
        refresh_interval: std::time::Duration::from_secs(60),
        ..MetricsConfig::default()
    };
    let collectors = MetricsCollectors::install(&handle, &config, CollectorSources::new(Some(fixture.pool.clone())))
        .expect("install itself stays available (the probe is the loud gate)")
        .expect("switch enabled");
    collectors.refresh_all().await;
    let render = handle.render();
    assert_eq!(
        exposition_value(
            &render,
            "libredev_metrics_collector_refresh_failures_total",
            "collector=\"db_queries\""
        ),
        Some(1.0),
        "the refresh failure is counted, not swallowed"
    );
    assert!(
        !render.contains("libredev_db_query_executions{"),
        "a failing source exports no digest series"
    );
    assert!(
        !render.contains("libredev_metrics_collector_last_refresh_timestamp_seconds{collector=\"db_queries\"}"),
        "a failed refresh never stamps freshness"
    );

    drop(collectors);
    drop(handle);
    fixture.finish().await;
}

/// The SQL-side fold under pressure: 300 rolled-up workspaces export at
/// most the cap plus the single overflow series, and the fold is exact —
/// per-refresh totals equal the seeded totals to the millisecond.
#[tokio::test]
async fn workspace_usage_export_stays_capped_with_exact_totals() {
    let Some(fixture) = Fixture::start("usage-cap").await else {
        return;
    };
    sqlx::query(
        "INSERT INTO usage_rollups (workspace_id, day, active_ms, ping_count) \
         SELECT gen_random_uuid(), CURRENT_DATE, gs, 1 FROM generate_series(1, 300) AS gs",
    )
    .execute(&fixture.pool)
    .await
    .expect("seed 300 usage rollups");

    let handle = Metrics::default().into_handle();
    let config = MetricsConfig {
        collect_workspace_stats: true,
        refresh_interval: std::time::Duration::from_secs(60),
        ..MetricsConfig::default()
    };
    let collectors = MetricsCollectors::install(&handle, &config, CollectorSources::new(Some(fixture.pool.clone())))
        .expect("install")
        .expect("switch enabled");
    collectors.refresh_all().await;
    let render = handle.render();

    let active = exposition_series(&render, "libredev_workspace_usage_active_ms");
    assert_eq!(active.len(), 257, "256 kept series plus the single overflow fold");
    let exported_total: f64 = active.iter().map(|(_, value)| value).sum();
    assert_eq!(exported_total, 45_150.0, "fold keeps the per-refresh total exact");
    let pings = exposition_series(&render, "libredev_workspace_usage_pings");
    assert_eq!(pings.len(), 257);
    let ping_total: f64 = pings.iter().map(|(_, value)| value).sum();
    assert_eq!(ping_total, 300.0);
    assert_eq!(
        exposition_value(
            &render,
            "libredev_workspace_usage_active_ms",
            &format!("workspace=\"{OVERFLOW_LABEL}\"")
        ),
        Some(990.0),
        "overflow holds exactly the 44 smallest days (sum 1..=44)"
    );

    drop(collectors);
    drop(handle);
    fixture.finish().await;
}
