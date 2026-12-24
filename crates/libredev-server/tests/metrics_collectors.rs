//! Opt-in metrics collectors through the real ops listener (spec 17
//! section 2.3 collector rows; `reports/metrics-collection-switches.md`).
//! One test proves an enabled switch renders its families — collector data
//! plus cadence/freshness heartbeat — through `serve_metrics` with the
//! shared registry and the immediate first refresher tick; the other pins
//! that the shipped all-off config leaves the exposition without a single
//! collector series.

use std::{net::SocketAddr, sync::Arc, time::Duration};

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use libredev_config::MetricsConfig;
use libredev_server::{
    metrics::{
        OpsStop,
        collectors::{
            AgentProjection, CollectorSources, MetricsCollectors, ProjectionSource,
            WorkspaceProjection, WorkspaceUsageRow,
        },
        serve_metrics,
    },
    middleware::Metrics,
};
use tokio::{
    net::{TcpListener, TcpStream},
    time::sleep,
};

/// Queue-free scripted projection source: the collectors see exactly the
/// deployment-projection shape the unit tests pin, and repeated ticks
/// simply repeat it (the refreshers never mutate the script).
struct FakeProjection;

#[async_trait]
impl ProjectionSource for FakeProjection {
    async fn agent_projection(&self, _to: DateTime<Utc>) -> Result<AgentProjection, String> {
        Ok(AgentProjection {
            connections: vec![("ssh".to_owned(), 3)],
            latency_p50_ms: Some(20.0),
            latency_p95_ms: Some(29.0),
            app_sessions: vec![("app.example:8443".to_owned(), 2)],
            app_data_invalid: false,
        })
    }

    async fn workspace_projection(&self) -> Result<WorkspaceProjection, String> {
        Ok(WorkspaceProjection {
            status_counts: vec![("running".to_owned(), 1), ("stopped".to_owned(), 0)],
            usage_today: vec![WorkspaceUsageRow {
                workspace: "11111111-1111-7111-8111-111111111111".to_owned(),
                active_ms: 1_500,
                pings: 7,
            }],
        })
    }
}

async fn wait_until_serving(addr: SocketAddr) {
    for _ in 0..250 {
        if TcpStream::connect(("127.0.0.1", addr.port())).await.is_ok() {
            return;
        }
        sleep(Duration::from_millis(20)).await;
    }
    panic!("listener on {addr} never started serving");
}

async fn scrape(url: &str) -> String {
    let response = reqwest::get(url).await.expect("scrape");
    assert_eq!(response.status().as_u16(), 200, "loopback scrape is auth-free");
    response.text().await.expect("exposition body")
}

/// Poll the exposition until `needle` appears (the immediate first refresher
/// tick lands asynchronously), failing with the last body for context.
async fn scrape_until(url: &str, needle: &str) -> String {
    let mut body = String::new();
    for _ in 0..250 {
        body = scrape(url).await;
        if body.contains(needle) {
            return body;
        }
        sleep(Duration::from_millis(20)).await;
    }
    panic!("exposition never gained {needle}; last body:\n{body}");
}

#[tokio::test]
async fn enabled_switches_render_collector_families_on_the_metrics_listener() {
    let handle = Metrics::default().into_handle();
    // Long cadence: the immediate first tick is what this test watches, and
    // no second tick can race the assertions.
    let config = MetricsConfig {
        collect_agent_stats: true,
        collect_workspace_stats: true,
        refresh_interval: Duration::from_secs(3_600),
        ..MetricsConfig::default()
    };
    let collectors = MetricsCollectors::install(
        &handle,
        &config,
        CollectorSources::default().with_projection_source(Arc::new(FakeProjection)),
    )
    .expect("install")
    .expect("switches enabled");

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind metrics");
    let addr = listener.local_addr().expect("local addr");
    let stop = OpsStop::new();
    let server = tokio::spawn(serve_metrics(listener, Arc::clone(&handle), None, stop.subscribe()));
    wait_until_serving(addr).await;

    let handles = collectors.spawn_refreshers(&stop);
    let url = format!("http://127.0.0.1:{}/metrics", addr.port());
    let body = scrape_until(&url, "libredev_agent_connection_count{method=\"ssh\"} 3").await;

    // Collector data equals the projection, cadence and freshness render,
    // and the disabled db switch contributes nothing.
    assert!(body.contains("libredev_agent_connection_latency_ms{quantile=\"p50\"} 20"));
    assert!(body.contains("libredev_agent_connection_latency_ms{quantile=\"p95\"} 29"));
    assert!(body.contains("libredev_agent_app_session_count{app=\"app.example:8443\"} 2"));
    assert!(body.contains("libredev_workspace_count{status=\"running\"} 1"));
    assert!(body.contains("libredev_workspace_count{status=\"stopped\"} 0"));
    assert!(
        body.contains(
            "libredev_workspace_usage_active_ms{workspace=\"11111111-1111-7111-8111-111111111111\"} 1500"
        ),
        "per-workspace usage series: {body}"
    );
    assert!(
        body.contains(
            "libredev_workspace_usage_pings{workspace=\"11111111-1111-7111-8111-111111111111\"} 7"
        )
    );
    assert!(
        body.contains("libredev_metrics_collector_refresh_interval_seconds{collector=\"agent_stats\"} 3600"),
        "cadence series: {body}"
    );
    assert!(body.contains("libredev_metrics_collector_last_refresh_timestamp_seconds{collector=\"workspace_stats\"}"));
    assert!(
        !body.contains("libredev_metrics_collector_refresh_failures_total"),
        "a clean refresh must not fabricate a failure series"
    );
    assert!(!body.contains("libredev_db_query"), "db switch stays off");
    assert!(
        body.contains("libredev_ws_connections"),
        "the pre-existing families keep rendering"
    );

    stop.stop();
    for handle in handles {
        handle.await.expect("refresher exits on stop");
    }
    server.await.expect("metrics server task").expect("serve_metrics");
}

#[tokio::test]
async fn shipped_all_off_defaults_add_no_collector_series_at_all() {
    let handle = Metrics::default().into_handle();
    // The shipped config (every switch false) must install nothing.
    let installed = MetricsCollectors::install(&handle, &MetricsConfig::default(), CollectorSources::default())
        .expect("the disabled posture is never an error");
    assert!(installed.is_none());

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind metrics");
    let addr = listener.local_addr().expect("local addr");
    let stop = OpsStop::new();
    let server = tokio::spawn(serve_metrics(listener, Arc::clone(&handle), None, stop.subscribe()));
    wait_until_serving(addr).await;

    let url = format!("http://127.0.0.1:{}/metrics", addr.port());
    let body = scrape(&url).await;
    assert!(
        body.contains("libredev_ws_connections"),
        "the listener serves its pre-collector families: {body}"
    );
    for family in [
        "libredev_db_query_executions",
        "libredev_db_query_duration_seconds",
        "libredev_agent_connection_count",
        "libredev_agent_app_session_count",
        "libredev_workspace_count",
        "libredev_workspace_usage_active_ms",
        "libredev_metrics_collector_last_refresh_timestamp_seconds",
        "libredev_metrics_collector_refresh_interval_seconds",
    ] {
        assert!(!body.contains(family), "disabled install leaked {family} into the exposition");
    }

    stop.stop();
    server.await.expect("metrics server task").expect("serve_metrics");
}
