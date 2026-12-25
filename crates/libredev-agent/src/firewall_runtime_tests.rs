//! Focused runtime-attachment tests for the agent firewall.
//!
//! These tests use only the crate's mock `AgentApi`, in-memory decision
//! queues, and watch channels. They deliberately open no agent, mesh, HTTP, or
//! TCP listener. The local-forward tests call the same crate-visible decision
//! seam that `LocalApi::forward` invokes immediately before its dial.

use std::sync::Arc;
use std::time::Duration;

use chrono::Utc;
use libredev_agent_api::{
    Ack, ConnectionAttempt, FirewallAction, FirewallDecisionLog, FirewallDirection, FirewallRule,
    FirewallRulesResponse, FirewallProtocol, MAX_FIREWALL_LOGS_PER_BATCH,
};

use crate::api::ApiError;
use crate::firewall::{
    DECISION_REPORT_INTERVAL, DecisionEngine, FirewallReporter, POLICY_REFRESH_INTERVAL,
};
use crate::testutil::MockApi;

const SESSION_ID: &str = "018f2f6d-7d60-7d6f-8d6f-2f6d7d60d6f2";
const PROCESS_NAME: &str = "libredev-agent";

fn rule(id: &str, priority: i32, action: FirewallAction, port: u16) -> FirewallRule {
    FirewallRule {
        id: id.to_owned(),
        priority,
        action,
        direction: FirewallDirection::Outbound,
        protocol: FirewallProtocol::Tcp,
        network: None,
        port_min: Some(port),
        port_max: Some(port),
    }
}

fn policy(
    version: i64,
    default_action: FirewallAction,
    rules: Vec<FirewallRule>,
) -> FirewallRulesResponse {
    FirewallRulesResponse {
        enabled: true,
        default_action,
        version,
        rules,
    }
}

fn attempt(port: u16) -> ConnectionAttempt {
    ConnectionAttempt {
        direction: FirewallDirection::Outbound,
        protocol: FirewallProtocol::Tcp,
        address: Some("127.0.0.1".parse().expect("loopback IP")),
        port: Some(port),
    }
}

fn decision(sequence_number: i64, action: FirewallAction) -> FirewallDecisionLog {
    FirewallDecisionLog {
        sequence_number,
        captured_at: Utc::now(),
        action,
        protocol: FirewallProtocol::Tcp,
        direction: FirewallDirection::Outbound,
        destination: "127.0.0.1:443".to_owned(),
        port: Some(443),
        matched_rule: Some("allow-rule".to_owned()),
    }
}

fn reporter(api: &Arc<MockApi>, engine: DecisionEngine) -> Arc<FirewallReporter> {
    Arc::new(FirewallReporter::with_engine(
        api.clone(),
        SESSION_ID,
        PROCESS_NAME,
        engine,
    ))
}

async fn yield_until(what: &str, mut condition: impl FnMut() -> bool) {
    for _ in 0..1_000 {
        if condition() {
            return;
        }
        tokio::task::yield_now().await;
    }
    panic!("condition not reached: {what}");
}

#[cfg(unix)]
#[tokio::test]
async fn local_forward_seam_enforces_and_reports_allow_deny_without_secrets() {
    let api = Arc::new(MockApi::default());
    let reporter = reporter(
        &api,
        DecisionEngine::from_policy(policy(
            4,
            FirewallAction::Deny,
            vec![
                rule("allow-web", 100, FirewallAction::Allow, 443),
                rule("deny-mail", 10, FirewallAction::Deny, 25),
            ],
        )),
    );
    let local = crate::localapi::LocalApi::new(std::path::Path::new("/unused"))
        .with_firewall(Arc::clone(&reporter));

    assert!(
        local
            .firewall_allows(443, "https://admin:credential-canary@127.0.0.1:443/v1")
            .expect("allow decision")
    );
    assert!(
        !local
            .firewall_allows(25, "127.0.0.1:25")
            .expect("deny decision")
    );

    reporter.flush().await.expect("report decisions");
    let requests = api.firewall_reports();
    assert_eq!(requests.len(), 1);
    let request = &requests[0];
    assert_eq!(request.session_id, SESSION_ID);
    assert_eq!(request.confined_process_name, PROCESS_NAME);
    assert_eq!(request.logs.len(), 2);
    assert_eq!(request.logs[0].action, FirewallAction::Allow);
    assert_eq!(request.logs[0].matched_rule.as_deref(), Some("allow-web"));
    assert_eq!(request.logs[1].action, FirewallAction::Deny);
    assert_eq!(request.logs[1].matched_rule, None);
    assert_eq!(request.logs[0].destination, "https://127.0.0.1:443/v1");
    assert!(!format!("{requests:?}").contains("credential-canary"));
    assert!(!format!("{requests:?}").contains("admin:"));
}

#[cfg(unix)]
#[tokio::test]
async fn local_forward_seam_preserves_disabled_and_unpublished_fail_open() {
    let mut disabled = policy(
        9,
        FirewallAction::Deny,
        vec![rule("deny-all-port", 1, FirewallAction::Deny, 25)],
    );
    disabled.enabled = false;
    let unpublished = policy(
        0,
        FirewallAction::Deny,
        vec![rule("not-published", 1, FirewallAction::Deny, 25)],
    );

    for engine in [
        DecisionEngine::from_policy(disabled),
        DecisionEngine::from_policy(unpublished),
        DecisionEngine::new(),
    ] {
        let api = Arc::new(MockApi::default());
        let reporter = reporter(&api, engine);
        let local = crate::localapi::LocalApi::new(std::path::Path::new("/unused"))
            .with_firewall(Arc::clone(&reporter));
        assert!(
            local
                .firewall_allows(25, "127.0.0.1:25")
                .expect("intentional fail-open")
        );
        reporter.flush().await.expect("report fail-open decision");
        let requests = api.firewall_reports();
        assert_eq!(requests[0].logs[0].action, FirewallAction::Allow);
        assert_eq!(requests[0].logs[0].matched_rule, None);
    }
}

#[tokio::test]
async fn policy_refresh_success_failure_and_stale_responses_keep_last_good() {
    let api = Arc::new(MockApi::default());
    let reporter = reporter(&api, DecisionEngine::new());
    api.push_firewall_rules(Ok(policy(
        2,
        FirewallAction::Deny,
        vec![rule("deny-mail", 1, FirewallAction::Deny, 25)],
    )));
    assert_eq!(reporter.refresh_policy().await.expect("initial policy"), 2);
    assert_eq!(
        reporter.engine().read().expect("engine lock").decide(&attempt(25)).action,
        FirewallAction::Deny
    );

    api.push_firewall_rules(Err(ApiError::Transport("offline".to_owned())));
    assert!(reporter.refresh_policy().await.is_err());
    assert_eq!(reporter.engine().read().expect("engine lock").version(), 2);
    assert_eq!(
        reporter.engine().read().expect("engine lock").decide(&attempt(25)).action,
        FirewallAction::Deny,
        "a failed pull must not erase the last published policy"
    );

    api.push_firewall_rules(Ok(policy(1, FirewallAction::Allow, Vec::new())));
    assert_eq!(reporter.refresh_policy().await.expect("stale pull"), 2);
    api.push_firewall_rules(Ok(policy(3, FirewallAction::Allow, Vec::new())));
    assert_eq!(reporter.refresh_policy().await.expect("newer policy"), 3);
    assert_eq!(
        reporter.engine().read().expect("engine lock").decide(&attempt(25)).action,
        FirewallAction::Allow
    );
}

#[tokio::test]
async fn bounded_reporting_caps_batches_and_replays_the_same_failed_prefix() {
    let api = Arc::new(MockApi::default());
    let reporter = reporter(&api, DecisionEngine::new());
    let last_sequence = i64::try_from(MAX_FIREWALL_LOGS_PER_BATCH).expect("batch cap fits i64");
    for sequence in 0..=last_sequence {
        reporter
            .queue_decision(decision(sequence, FirewallAction::Allow))
            .expect("queue decision");
    }

    api.push_firewall_report_result(Err(ApiError::Transport("offline".to_owned())));
    assert!(reporter.flush_bounded(1).await.is_err());
    assert_eq!(reporter.pending_len(), MAX_FIREWALL_LOGS_PER_BATCH + 1);

    api.push_firewall_report_result(Ok(Ack::ok()));
    assert_eq!(reporter.flush_bounded(1).await.expect("retry"), 1);
    assert_eq!(
        reporter.pending_len(),
        1,
        "one bounded pass acknowledges only one wire batch"
    );
    let requests = api.firewall_reports();
    assert_eq!(requests.len(), 2);
    assert_eq!(requests[0].logs, requests[1].logs);
    assert_eq!(requests[0].logs.len(), MAX_FIREWALL_LOGS_PER_BATCH);
    assert!(requests.iter().all(|request| request.logs.len() <= MAX_FIREWALL_LOGS_PER_BATCH));

    reporter.flush_bounded(1).await.expect("remaining decision");
    assert!(reporter.is_empty());
    let requests = api.firewall_reports();
    assert_eq!(requests.len(), 3);
    assert_eq!(requests[2].logs.len(), 1);
    assert_eq!(requests[2].logs[0].sequence_number, last_sequence);
}

#[tokio::test(start_paused = true)]
async fn epoch_worker_refreshes_policy_retries_reports_and_stops() {
    let api = Arc::new(MockApi::default());
    let reporter = reporter(&api, DecisionEngine::new());
    reporter
        .queue_decision(decision(0, FirewallAction::Deny))
        .expect("queue decision");
    api.push_firewall_report_result(Ok(Ack { ok: false }));
    api.push_firewall_report_result(Ok(Ack::ok()));

    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let task = tokio::spawn(Arc::clone(&reporter).run(stop_rx));
    yield_until("first report attempt", || api.firewall_reports().len() == 1).await;
    assert_eq!(reporter.pending_len(), 1);

    tokio::time::advance(DECISION_REPORT_INTERVAL).await;
    yield_until("scheduled report retry", || api.firewall_reports().len() >= 2).await;
    assert!(reporter.is_empty());
    let requests = api.firewall_reports();
    assert_eq!(requests[0].logs, requests[1].logs);

    api.push_firewall_rules(Ok(policy(8, FirewallAction::Deny, Vec::new())));
    tokio::time::advance(POLICY_REFRESH_INTERVAL).await;
    yield_until("scheduled policy refresh", || {
        reporter.engine().read().expect("engine lock").version() == 8
    })
    .await;

    stop_tx.send(true).expect("stop worker");
    tokio::time::timeout(Duration::from_secs(1), task)
        .await
        .expect("epoch stop reaches worker")
        .expect("worker does not panic");
}

#[tokio::test]
async fn epoch_stop_cancels_an_in_flight_report_and_reaps_the_worker() {
    let api = Arc::new(MockApi::default());
    api.set_firewall_report_gate(Some(Arc::new(tokio::sync::Notify::new())));
    let reporter = reporter(&api, DecisionEngine::new());
    reporter
        .queue_decision(decision(0, FirewallAction::Allow))
        .expect("queue decision");

    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let task = tokio::spawn(Arc::clone(&reporter).run(stop_rx));
    yield_until("in-flight report", || api.firewall_reports().len() == 1).await;
    stop_tx.send(true).expect("stop worker");
    tokio::time::timeout(Duration::from_secs(1), task)
        .await
        .expect("stop cancels the API wait")
        .expect("worker does not panic");
    assert_eq!(
        reporter.pending_len(),
        1,
        "cancelled and unacknowledged work remains available to the next epoch"
    );
}
