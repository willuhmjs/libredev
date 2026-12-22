mod agent_lifecycle_common;

use agent_lifecycle_common::{TempDir, harness};
use libredev_agent::lifecycle::{LifecycleError, LifecycleQueue, drain_pending};
use libredev_agent_api::AgentLifecycle;
use serde_json::json;

#[test]
fn build_journals_are_isolated_and_build_ids_cannot_escape_state() {
    let dir = TempDir::new("journal-builds");
    let mut build_a = LifecycleQueue::open_for_build(dir.path(), "build-a").unwrap();

    build_a.push(AgentLifecycle::Created).unwrap();
    build_a.push(AgentLifecycle::Starting).unwrap();
    build_a.push(AgentLifecycle::Ready).unwrap();
    assert!(matches!(
        build_a.push(AgentLifecycle::StartError),
        Err(LifecycleError::InvalidTransition { .. })
    ));
    assert!(matches!(
        build_a.push(AgentLifecycle::Starting),
        Err(LifecycleError::InvalidTransition { .. })
    ));
    assert_eq!(build_a.push(AgentLifecycle::Ready).unwrap(), None);

    let mut build_b = LifecycleQueue::open_for_build(dir.path(), "build-b").unwrap();
    assert_eq!(build_b.last(), None);
    build_b.push(AgentLifecycle::Created).unwrap();
    assert_eq!(build_a.last(), Some(AgentLifecycle::Ready));
    assert_eq!(build_b.last(), Some(AgentLifecycle::Created));
    assert!(dir.path().join("lifecycle/build-a.jsonl").is_file());
    assert!(dir.path().join("lifecycle/build-b.jsonl").is_file());
    assert!(matches!(
        LifecycleQueue::open_for_build(dir.path(), "../other"),
        Err(LifecycleError::InvalidBuildId)
    ));
}

#[test]
fn journal_replay_rejects_unknown_states_and_sibling_transitions() {
    let unknown_dir = TempDir::new("journal-unknown");
    write_journal(&unknown_dir, "build-a", &[json!({"state": "future_state"})]);
    let Err(error) = LifecycleQueue::open_for_build(unknown_dir.path(), "build-a") else {
        panic!("an unknown persisted state must not replay");
    };
    assert!(matches!(error, LifecycleError::Journal(_)));

    let sibling_dir = TempDir::new("journal-siblings");
    write_journal(
        &sibling_dir,
        "build-a",
        &[
            json!({"state": "created"}),
            json!({"state": "starting"}),
            json!({"state": "ready"}),
            json!({"state": "start_error"}),
        ],
    );
    let Err(error) = LifecycleQueue::open_for_build(sibling_dir.path(), "build-a") else {
        panic!("ready followed by its start_error sibling must not replay");
    };
    assert!(matches!(
        error,
        LifecycleError::InvalidTransition {
            from: Some(AgentLifecycle::Ready),
            to: AgentLifecycle::StartError,
        }
    ));
}

#[tokio::test]
async fn reopened_queue_drains_every_transition_in_order() {
    let harness = harness("journal-drain");
    let mut queue = LifecycleQueue::open_for_build(harness.dir.path(), "build-a").unwrap();
    for state in [
        AgentLifecycle::Created,
        AgentLifecycle::Starting,
        AgentLifecycle::Ready,
    ] {
        queue.push(state).unwrap();
    }

    let mut reopened = LifecycleQueue::open_for_build(harness.dir.path(), "build-a").unwrap();
    assert_eq!(
        drain_pending(harness.dyn_api.as_ref(), &mut reopened)
            .await
            .unwrap(),
        3
    );
    reopened.push(AgentLifecycle::ShuttingDown).unwrap();
    reopened.push(AgentLifecycle::Off).unwrap();
    assert_eq!(
        drain_pending(harness.dyn_api.as_ref(), &mut reopened)
            .await
            .unwrap(),
        2
    );

    let states: Vec<AgentLifecycle> = harness
        .api
        .lifecycle_requests()
        .iter()
        .map(|request| request.state)
        .collect();
    assert_eq!(
        states,
        vec![
            AgentLifecycle::Created,
            AgentLifecycle::Starting,
            AgentLifecycle::Ready,
            AgentLifecycle::ShuttingDown,
            AgentLifecycle::Off,
        ]
    );
    assert_eq!(reopened.pending(), Vec::new());
    let mut compacted = LifecycleQueue::open_for_build(harness.dir.path(), "build-a").unwrap();
    assert_eq!(compacted.last(), Some(AgentLifecycle::Off));
    assert_eq!(compacted.pending(), Vec::new());
    assert!(matches!(
        compacted.push(AgentLifecycle::Ready),
        Err(LifecycleError::InvalidTransition { .. })
    ));
}

fn write_journal(dir: &TempDir, build_id: &str, states: &[serde_json::Value]) {
    let directory = dir.path().join("lifecycle");
    std::fs::create_dir_all(&directory).unwrap();
    let mut raw = String::new();
    for (index, state) in states.iter().enumerate() {
        let mut record = state.as_object().unwrap().clone();
        record.insert("changed_at".to_owned(), json!(chrono::Utc::now()));
        record.insert("idempotency_key".to_owned(), json!(format!("key-{index}")));
        record.insert("acked".to_owned(), json!(false));
        raw.push_str(&serde_json::to_string(&record).unwrap());
        raw.push('\n');
    }
    std::fs::write(directory.join(format!("{build_id}.jsonl")), raw).unwrap();
}
