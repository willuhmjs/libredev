#![cfg(unix)]

mod agent_lifecycle_common;

use std::collections::HashMap;
use std::time::Duration;

use agent_lifecycle_common::{Harness, harness};
use libredev_agent::metadata::MetadataReporter;
use libredev_agent_api::{MetadataCollector, MetadataReport};

#[tokio::test]
async fn collectors_run_concurrently_and_report_captured_output() {
    let harness = harness("metadata-concurrent");
    let a_ready = harness.dir.path().join("a.ready");
    let b_ready = harness.dir.path().join("b.ready");
    let collectors = vec![
        collector(
            "a",
            &barrier_script(&a_ready, &b_ready, "alpha-value"),
            60_000,
            3_000,
        ),
        collector(
            "b",
            &barrier_script(&b_ready, &a_ready, "beta-value"),
            60_000,
            3_000,
        ),
    ];
    let mut reporter = reporter(&harness);
    let env = HashMap::new();
    reporter
        .tick(&harness.dyn_api, &collectors, harness.dir.path(), &env)
        .await;

    let reports = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            tokio::time::sleep(Duration::from_millis(10)).await;
            reporter
                .tick(&harness.dyn_api, &collectors, harness.dir.path(), &env)
                .await;
            let reports = flattened_reports(&harness);
            if reports.len() == 2 {
                break reports;
            }
        }
    })
    .await
    .expect("both concurrent collectors should report");

    assert_report(&reports, "a", "alpha-value");
    assert_report(&reports, "b", "beta-value");
}

#[tokio::test]
async fn slow_collector_is_singleflight_not_queued() {
    let harness = harness("metadata-singleflight");
    let count_path = harness.dir.path().join("runs");
    let release_path = harness.dir.path().join("release");
    let script = format!(
        "printf 'run\\n' >> '{}'; i=0; while [ ! -f '{}' ] && [ $i -lt 500 ]; do \
         sleep 0.01; i=$((i+1)); done; [ -f '{}' ] || exit 9; printf 'finished'",
        count_path.display(),
        release_path.display(),
        release_path.display()
    );
    let collectors = vec![collector("slow", &script, 100, 6_000)];
    let mut reporter = reporter(&harness);
    let env = HashMap::new();
    reporter
        .tick(&harness.dyn_api, &collectors, harness.dir.path(), &env)
        .await;
    wait_for_file(&count_path).await;

    reporter
        .tick(&harness.dyn_api, &collectors, harness.dir.path(), &env)
        .await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    std::fs::write(&release_path, "go").unwrap();
    assert_eq!(
        line_count(&count_path),
        1,
        "a slow key must not queue a twin"
    );

    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            reporter
                .tick(&harness.dyn_api, &collectors, harness.dir.path(), &env)
                .await;
            if !harness.api.metadata_requests().is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the released collector should report");
    assert_eq!(line_count(&count_path), 1);
    assert_report(&flattened_reports(&harness), "slow", "finished");
}

#[tokio::test]
async fn failed_report_retries_without_recollecting_once_only_key() {
    let harness = harness("metadata-retry");
    let count_path = harness.dir.path().join("runs");
    let script = format!(
        "printf 'run\\n' >> '{}'; printf 'retry-value'",
        count_path.display()
    );
    let collectors = vec![collector("once", &script, 0, 1_000)];
    harness.api.fail_metadata_reports(1);
    let mut reporter = reporter(&harness);
    let env = HashMap::new();
    reporter
        .tick(&harness.dyn_api, &collectors, harness.dir.path(), &env)
        .await;

    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            reporter
                .tick(&harness.dyn_api, &collectors, harness.dir.path(), &env)
                .await;
            if harness.api.metadata_requests().len() >= 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the failed metadata report should be retried");

    assert_eq!(line_count(&count_path), 1);
    let requests = harness.api.metadata_requests();
    assert_eq!(requests.len(), 2);
    assert_report(&requests[1].metadata, "once", "retry-value");
}

fn reporter(harness: &Harness) -> MetadataReporter {
    MetadataReporter::new(
        harness.runner.clone(),
        harness.sender.clone(),
        0,
        harness.dir.path().join("script-data"),
    )
}

fn collector(key: &str, script: &str, interval_ms: i64, timeout_ms: i64) -> MetadataCollector {
    MetadataCollector {
        display_name: key.to_owned(),
        key: key.to_owned(),
        script: script.to_owned(),
        interval_ms,
        timeout_ms,
    }
}

fn barrier_script(
    own_ready: &std::path::Path,
    other_ready: &std::path::Path,
    value: &str,
) -> String {
    format!(
        "printf 'ready' > '{}'; i=0; while [ ! -f '{}' ] && [ $i -lt 200 ]; do \
         sleep 0.01; i=$((i+1)); done; [ -f '{}' ] || exit 9; printf '{}'",
        own_ready.display(),
        other_ready.display(),
        other_ready.display(),
        value
    )
}

fn flattened_reports(harness: &Harness) -> Vec<MetadataReport> {
    harness
        .api
        .metadata_requests()
        .into_iter()
        .flat_map(|request| request.metadata)
        .collect()
}

fn assert_report(reports: &[MetadataReport], key: &str, value: &str) {
    let report = reports
        .iter()
        .find(|report| report.key == key)
        .unwrap_or_else(|| panic!("missing report for {key}: {reports:?}"));
    assert_eq!(report.value.as_deref(), Some(value), "{report:?}");
    assert_eq!(report.error, None, "{report:?}");
}

async fn wait_for_file(path: &std::path::Path) {
    tokio::time::timeout(Duration::from_secs(2), async {
        while !path.is_file() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("collector did not start");
}

fn line_count(path: &std::path::Path) -> usize {
    std::fs::read_to_string(path).unwrap().lines().count()
}
