mod agent_lifecycle_common;

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use agent_lifecycle_common::harness;
use libredev_agent::stats::{StatsCounters, run_with_counters};

#[tokio::test]
async fn live_counters_reach_the_wire_and_close_safely() {
    let harness = harness("stats-counters");
    let counters = Arc::new(StatsCounters::new());
    counters.session_closed();
    counters.session_opened();
    counters.session_opened();
    counters.session_closed();
    counters.connection_opened("pty");
    counters.connection_opened("pty");
    counters.connection_closed("pty");
    counters.connection_opened("http");
    counters.connection_closed("http");
    counters.connection_opened(" ");
    counters.connection_closed("missing");
    counters.record_rx_bytes(10);
    counters.record_rx_bytes(5);
    counters.record_tx_bytes(7);

    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let task = tokio::spawn(run_with_counters(
        harness.dyn_api.clone(),
        42,
        Duration::from_millis(10),
        counters,
        stop_rx,
    ));
    tokio::time::timeout(Duration::from_secs(2), async {
        while harness.api.stats_requests().is_empty() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("stats report was not emitted");
    stop_tx.send(true).unwrap();
    tokio::time::timeout(Duration::from_secs(1), task)
        .await
        .expect("stats reporter did not stop")
        .expect("stats reporter panicked");

    let requests = harness.api.stats_requests();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].epoch, 42);
    let stats = &requests[0].stats;
    assert_eq!(stats.session_count, 1);
    assert_eq!(stats.rx_bytes, 15);
    assert_eq!(stats.tx_bytes, 7);
    assert_eq!(
        stats.connections_by_protocol,
        BTreeMap::from([("pty".to_owned(), 1), ("unknown".to_owned(), 1)])
    );
}
