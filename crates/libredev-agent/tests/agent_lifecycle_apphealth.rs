mod agent_lifecycle_common;

use std::sync::Arc;
use std::time::Duration;

use agent_lifecycle_common::{Harness, harness};
use libredev_agent::apphealth;
use libredev_agent_api::{AppHealth, AppHealthReport, AppHealthcheck, AppSpec};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::task::JoinHandle;

#[tokio::test]
async fn due_http_probes_run_concurrently() {
    let harness = harness("apphealth-concurrent");
    let barrier = Arc::new(tokio::sync::Barrier::new(2));
    let (url_a, server_a) = barrier_server(barrier.clone()).await;
    let (url_b, server_b) = barrier_server(barrier).await;
    let apps = vec![app("a", &url_a, 500), app("b", &url_b, 500)];
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let task = tokio::spawn(apphealth::run(
        harness.dyn_api.clone(),
        http_client(),
        apps,
        stop_rx,
    ));

    let reports = wait_for_health(
        &harness,
        &[("a", AppHealth::Healthy), ("b", AppHealth::Healthy)],
    )
    .await;
    assert_eq!(latest(&reports, "a").reason, None);
    assert_eq!(latest(&reports, "b").reason, None);
    stop_task(&stop_tx, task).await;
    server_a.await.unwrap();
    server_b.await.unwrap();
}

#[tokio::test]
async fn http_probe_timeout_becomes_an_unhealthy_report_with_a_reason() {
    let harness = harness("apphealth-timeout");
    let (url, server) = hanging_server().await;
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let task = tokio::spawn(apphealth::run(
        harness.dyn_api.clone(),
        http_client(),
        vec![app("slow", &url, 100)],
        stop_rx,
    ));

    let reports = wait_for_health(&harness, &[("slow", AppHealth::Unhealthy)]).await;
    let reason = latest(&reports, "slow").reason.as_deref().unwrap_or("");
    assert!(reason.contains("timed out after 100 ms"), "{reason}");
    stop_task(&stop_tx, task).await;
    server.abort();
    let _ = server.await;
}

fn app(id: &str, url: &str, interval_ms: i64) -> AppSpec {
    AppSpec {
        id: id.to_owned(),
        healthcheck: Some(AppHealthcheck {
            url: url.to_owned(),
            interval_ms,
            failure_threshold: 1,
        }),
        ..AppSpec::default()
    }
}

fn http_client() -> reqwest::Client {
    reqwest::Client::builder()
        .no_proxy()
        .build()
        .expect("build test HTTP client")
}

async fn barrier_server(barrier: Arc<tokio::sync::Barrier>) -> (String, JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/health", listener.local_addr().unwrap());
    let task = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut request = [0; 1024];
        let _ = socket.read(&mut request).await.unwrap();
        barrier.wait().await;
        socket
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
    });
    (url, task)
}

async fn hanging_server() -> (String, JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/health", listener.local_addr().unwrap());
    let task = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut request = [0; 1024];
        let _ = socket.read(&mut request).await.unwrap();
        tokio::time::sleep(Duration::from_secs(30)).await;
    });
    (url, task)
}

async fn wait_for_health(
    harness: &Harness,
    expected: &[(&str, AppHealth)],
) -> Vec<AppHealthReport> {
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let reports: Vec<AppHealthReport> = harness
                .api
                .app_health_requests()
                .into_iter()
                .flat_map(|request| request.healths)
                .collect();
            if expected.iter().all(|(id, health)| {
                reports
                    .iter()
                    .rfind(|report| report.app_id == *id)
                    .is_some_and(|report| report.health == *health)
            }) {
                break reports;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("health reports did not reach {expected:?}"))
}

fn latest<'a>(reports: &'a [AppHealthReport], id: &str) -> &'a AppHealthReport {
    reports
        .iter()
        .rfind(|report| report.app_id == id)
        .unwrap_or_else(|| panic!("missing health report for {id}"))
}

async fn stop_task(stop_tx: &tokio::sync::watch::Sender<bool>, task: JoinHandle<()>) {
    stop_tx.send(true).unwrap();
    tokio::time::timeout(Duration::from_secs(1), task)
        .await
        .expect("app health did not stop")
        .expect("app health task panicked");
}
