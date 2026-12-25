//! Gate 120 wire-level tests for the live REST AgentControl adapter.
//!
//! WRITE ONLY: these tests were authored but not compiled or executed under
//! the gate restriction. The raw-TCP double records real driver requests and
//! emits product-shaped JSON/SSE; it never supplies driver measurements.

use libredev_loadtest::config::{ChaosConfig, TargetConfig};
use libredev_loadtest::driver::{
    metadata_event_value, synthetic_metadata_value, AgentHandle, AgentControl, DriverError,
    LoadDriver, RestDriver, StreamKind, WorkspaceHandle, AGENT_POLL_INTERVAL,
    MAX_SYNTHETIC_MESSAGES, MAX_SYNTHETIC_PAYLOAD_BYTES, MAX_TRANSITION_PARTICIPANTS,
    SYNTHETIC_METADATA_KEY,
};
use serde_json::{json, Value};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;

const TS: &str = "2026-12-25T00:00:00Z";
const WORKSPACE_ID: &str = "01950000-0000-7000-8000-000000000001";
const OTHER_WORKSPACE_ID: &str = "01950000-0000-7000-8000-000000000002";
const AGENT_ID: &str = "01950000-0000-7000-8000-000000000011";
const BUILD_ID: &str = "01950000-0000-7000-8000-000000000021";
const JOB_ID: &str = "01950000-0000-7000-8000-000000000022";
const TOKEN: &str = "ldv_ag_gate120";

fn agent() -> AgentHandle {
    AgentHandle {
        id: AGENT_ID.to_owned(),
        workspace_id: WORKSPACE_ID.to_owned(),
        name: "dev".to_owned(),
    }
}

fn workspace(id: &str) -> WorkspaceHandle {
    WorkspaceHandle {
        id: id.to_owned(),
        name: format!("workspace-{id}"),
        build_id: Some(BUILD_ID.to_owned()),
    }
}

#[derive(Debug, Clone)]
struct RecordedRequest {
    method: String,
    path: String,
    head: String,
    body: Value,
}

#[derive(Debug)]
struct Behavior {
    detail_states: Mutex<VecDeque<String>>,
    detail_fallback: Mutex<String>,
    hang_detail: AtomicBool,
    oversized_credentials: AtomicBool,
    credential_status: AtomicU16,
    startup_status: AtomicU16,
    close_status: AtomicU16,
    transition_status: AtomicU16,
    epoch: AtomicU64,
    heartbeats: AtomicU64,
    closes: AtomicU64,
    metadata: Mutex<Vec<(String, String)>>,
}

impl Default for Behavior {
    fn default() -> Self {
        Self {
            detail_states: Mutex::new(VecDeque::new()),
            detail_fallback: Mutex::new("connected".to_owned()),
            hang_detail: AtomicBool::new(false),
            oversized_credentials: AtomicBool::new(false),
            credential_status: AtomicU16::new(200),
            startup_status: AtomicU16::new(200),
            close_status: AtomicU16::new(200),
            transition_status: AtomicU16::new(201),
            epoch: AtomicU64::new(0),
            heartbeats: AtomicU64::new(0),
            closes: AtomicU64::new(0),
            metadata: Mutex::new(Vec::new()),
        }
    }
}

impl Behavior {
    fn set_details(&self, states: &[&str], fallback: &str) {
        *self
            .detail_states
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) =
            states.iter().map(|state| (*state).to_owned()).collect();
        *self
            .detail_fallback
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = fallback.to_owned();
    }

    fn write_metadata(&self, key: &str, value: &str) {
        let mut metadata = self
            .metadata
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(existing) = metadata.iter_mut().find(|(candidate, _)| candidate == key) {
            existing.1 = value.to_owned();
        } else {
            metadata.push((key.to_owned(), value.to_owned()));
        }
    }

    fn metadata_json(&self) -> Value {
        let metadata = self
            .metadata
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Value::Array(
            metadata
                .iter()
                .map(|(key, value)| {
                    json!({
                        "collected_at": TS,
                        "age_seconds": 0,
                        "key": key.as_str(),
                        "display_name": key.as_str(),
                        "value": value.as_str(),
                        "error": "",
                    })
                })
                .collect(),
        )
    }
}

struct MockServer {
    base_url: String,
    behavior: Arc<Behavior>,
    requests: Arc<Mutex<Vec<RecordedRequest>>>,
    stop: tokio::sync::watch::Sender<bool>,
    task: JoinHandle<()>,
}

impl MockServer {
    async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind mock server");
        let address = listener.local_addr().expect("mock address");
        let behavior = Arc::new(Behavior::default());
        let requests = Arc::new(Mutex::new(Vec::new()));
        let (stop, mut stop_rx) = tokio::sync::watch::channel(false);
        let task_behavior = Arc::clone(&behavior);
        let task_requests = Arc::clone(&requests);
        let task = tokio::spawn(async move {
            let mut connections = tokio::task::JoinSet::new();
            loop {
                tokio::select! {
                    _ = stop_rx.changed() => break,
                    accepted = listener.accept() => {
                        let Ok((socket, _)) = accepted else { break };
                        let behavior = Arc::clone(&task_behavior);
                        let requests = Arc::clone(&task_requests);
                        connections.spawn(async move {
                            handle_connection(socket, behavior, requests).await;
                        });
                    }
                    joined = connections.join_next(), if !connections.is_empty() => {
                        let _ = joined;
                    }
                }
            }
            connections.abort_all();
        });
        Self {
            base_url: format!("http://{address}"),
            behavior,
            requests,
            stop,
            task,
        }
    }

    fn driver(&self) -> RestDriver {
        RestDriver::new(
            &self.base_url,
            Some("user-token"),
            TargetConfig::default(),
            ChaosConfig::default(),
        )
    }

    fn requests(&self) -> Vec<RecordedRequest> {
        self.requests
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    fn count(&self, path: &str) -> usize {
        self.requests()
            .iter()
            .filter(|request| request.path.contains(path))
            .count()
    }

    async fn wait_for_path(&self, path: &str, count: usize) {
        tokio::time::timeout(Duration::from_secs(3), async {
            while self.count(path) < count {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("timed out waiting for {path} request {count}"));
    }
}

impl Drop for MockServer {
    fn drop(&mut self) {
        let _ = self.stop.send(true);
        self.task.abort();
    }
}

async fn read_request(socket: &mut TcpStream) -> Option<RecordedRequest> {
    let mut bytes = Vec::new();
    let header_end = loop {
        if let Some(position) = bytes.windows(4).position(|window| window == b"\r\n\r\n") {
            break position + 4;
        }
        if bytes.len() > 64 * 1024 {
            return None;
        }
        let mut chunk = [0_u8; 1024];
        let read = match tokio::time::timeout(Duration::from_secs(2), socket.read(&mut chunk)).await {
            Ok(Ok(read)) => read,
            _ => return None,
        };
        if read == 0 {
            return None;
        }
        bytes.extend_from_slice(&chunk[..read]);
    };
    let head = String::from_utf8_lossy(&bytes[..header_end]).into_owned();
    let content_length = head
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            if name.eq_ignore_ascii_case("content-length") {
                value.trim().parse::<usize>().ok()
            } else {
                None
            }
        })
        .unwrap_or(0);
    let mut body = bytes[header_end..].to_vec();
    while body.len() < content_length {
        let mut chunk = [0_u8; 1024];
        let read = match tokio::time::timeout(Duration::from_secs(2), socket.read(&mut chunk)).await {
            Ok(Ok(read)) => read,
            _ => return None,
        };
        if read == 0 {
            return None;
        }
        body.extend_from_slice(&chunk[..read]);
    }
    body.truncate(content_length);
    let mut first_line = head.lines().next().unwrap_or_default().split_whitespace();
    let method = first_line.next().unwrap_or_default().to_owned();
    let path = first_line.next().unwrap_or_default().to_owned();
    let body = if body.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&body).unwrap_or(Value::Null)
    };
    Some(RecordedRequest {
        method,
        path,
        head,
        body,
    })
}

async fn send_response(
    socket: &mut TcpStream,
    status: u16,
    content_type: &str,
    body: &[u8],
) -> std::io::Result<()> {
    let head = format!(
        "HTTP/1.1 {status} TEST\r\ncontent-type: {content_type}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
        body.len()
    );
    socket.write_all(head.as_bytes()).await?;
    socket.write_all(body).await?;
    socket.shutdown().await
}

async fn send_json(socket: &mut TcpStream, status: u16, value: Value) -> std::io::Result<()> {
    send_response(
        socket,
        status,
        "application/json",
        &serde_json::to_vec(&value).expect("mock JSON"),
    )
    .await
}

async fn send_sse_head(socket: &mut TcpStream) -> std::io::Result<()> {
    socket
        .write_all(
            b"HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\nconnection: close\r\n\r\n",
        )
        .await
}

fn build_response(workspace_id: &str, transition: &str) -> Value {
    json!({
        "id": BUILD_ID,
        "workspace_id": workspace_id,
        "workspace_name": "dev",
        "template_version_id": WORKSPACE_ID,
        "template_version_name": "v1",
        "build_number": 2,
        "transition": transition,
        "reason": "initiator",
        "initiator_id": WORKSPACE_ID,
        "job": {
            "id": JOB_ID,
            "status": "succeeded",
            "created_at": TS,
            "started_at": TS,
            "completed_at": TS,
            "canceled_at": null
        },
        "status": if transition == "stop" { "stopped" } else { "running" },
        "daily_cost_credits": null,
        "daily_cost_ms": null,
        "created_at": TS,
        "updated_at": TS,
        "has_external_agent": false,
        "resources": []
    })
}

async fn handle_connection(
    mut socket: TcpStream,
    behavior: Arc<Behavior>,
    requests: Arc<Mutex<Vec<RecordedRequest>>>,
) {
    let Some(request) = read_request(&mut socket).await else {
        return;
    };
    let method = request.method.clone();
    let path = request.path.clone();
    let body = request.body.clone();
    requests
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .push(request);
    let route = path.split('?').next().unwrap_or(&path);

    if method == "GET" && route.ends_with("/external-agent/dev/credentials") {
        if behavior.oversized_credentials.load(Ordering::SeqCst) {
            let _ = send_response(
                &mut socket,
                200,
                "application/json",
                &vec![b' '; 1024 * 1024 + 1],
            )
            .await;
            return;
        }
        let status = behavior.credential_status.load(Ordering::SeqCst);
        if status != 200 {
            let _ = send_json(&mut socket, status, json!({"message": "no credential"})).await;
        } else {
            let _ = send_json(
                &mut socket,
                200,
                json!({"command": "test", "agent_token": TOKEN}),
            )
            .await;
        }
        return;
    }
    if method == "POST" && route == "/api/v1/agent/hello" {
        let epoch = behavior.epoch.fetch_add(1, Ordering::SeqCst) + 1;
        let _ = send_json(
            &mut socket,
            200,
            json!({"epoch": epoch, "heartbeat_interval_ms": 1000}),
        )
        .await;
        return;
    }
    if method == "POST" && route == "/api/v1/agent/startup" {
        let status = behavior.startup_status.load(Ordering::SeqCst);
        let _ = send_json(&mut socket, status, json!({"ok": status == 200})).await;
        return;
    }
    if method == "POST" && route == "/api/v1/agent/heartbeat" {
        behavior.heartbeats.fetch_add(1, Ordering::SeqCst);
        let _ = send_json(&mut socket, 200, json!({"ok": true})).await;
        return;
    }
    if method == "POST" && route == "/api/v1/agent/close" {
        behavior.closes.fetch_add(1, Ordering::SeqCst);
        let status = behavior.close_status.load(Ordering::SeqCst);
        let _ = send_json(&mut socket, status, json!({"ok": status == 200})).await;
        return;
    }
    if method == "POST" && route == "/api/v1/agent/metadata" {
        if let Some(report) = body["metadata"].as_array().and_then(|reports| reports.first()) {
            behavior.write_metadata(
                report["key"].as_str().unwrap_or_default(),
                report["value"].as_str().unwrap_or_default(),
            );
        }
        let _ = send_json(&mut socket, 200, json!({"ok": true})).await;
        return;
    }
    if method == "GET" && route == format!("/api/v1/agents/{AGENT_ID}/metadata/watch") {
        if send_sse_head(&mut socket).await.is_err() {
            return;
        }
        let mut previous: Option<String> = None;
        loop {
            let payload = behavior.metadata_json().to_string();
            if previous.as_deref() != Some(&payload) {
                let frame = format!("event: agent-metadata\ndata: {payload}\n\n");
                if socket.write_all(frame.as_bytes()).await.is_err() {
                    return;
                }
                previous = Some(payload);
            }
            let mut byte = [0_u8; 1];
            match socket.try_read(&mut byte) {
                Ok(0) => return,
                Ok(_) => {}
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(_) => return,
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
    if method == "GET" && route == format!("/api/v1/agents/{AGENT_ID}") {
        if behavior.hang_detail.load(Ordering::SeqCst) {
            std::future::pending::<()>().await;
        }
        let status = behavior
            .detail_states
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .pop_front()
            .unwrap_or_else(|| {
                behavior
                    .detail_fallback
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .clone()
            });
        let _ = send_json(&mut socket, 200, json!({"status": status})).await;
        return;
    }
    if method == "GET" && route == format!("/api/v1/agents/{AGENT_ID}/startup-logs") {
        if send_sse_head(&mut socket).await.is_err() {
            return;
        }
        let frame = format!(
            "id: 7004\ndata: {{\"id\":7004,\"created_at\":\"{TS}\",\"output\":\"line\",\"level\":\"info\",\"source_id\":\"{AGENT_ID}\"}}\n\n"
        );
        if socket.write_all(frame.as_bytes()).await.is_err() {
            return;
        }
        loop {
            let mut byte = [0_u8; 1];
            match socket.try_read(&mut byte) {
                Ok(0) => return,
                Ok(_) => {}
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(_) => return,
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
    if method == "POST"
        && route
            .strip_prefix("/api/v1/workspaces/")
            .is_some_and(|rest| rest.ends_with("/builds"))
    {
        let status = behavior.transition_status.load(Ordering::SeqCst);
        if !(200..300).contains(&status) {
            let _ = send_json(&mut socket, status, json!({"message": "transition refused"})).await;
            return;
        }
        let workspace_id = route
            .trim_start_matches("/api/v1/workspaces/")
            .trim_end_matches("/builds");
        let transition = body["transition"].as_str().unwrap_or("stop");
        let _ = send_json(
            &mut socket,
            status,
            build_response(workspace_id, transition),
        )
        .await;
        return;
    }
    let _ = send_json(&mut socket, 404, json!({"message": "unmounted"})).await;
}

#[tokio::test]
async fn reconnect_uses_product_status_and_stale_generations_are_refused() {
    let server = MockServer::start().await;
    let driver = server.driver();
    assert!(driver.as_agent_control().is_some());
    let first = driver.connect_agent(&agent()).await.expect("first connect");
    driver.kill_connection(&first).await.expect("abrupt kill");

    server
        .behavior
        .set_details(&["connected", "connected", "disconnected"], "disconnected");
    let started = tokio::time::Instant::now();
    let detected = driver
        .wait_disconnect_detected(&agent(), Duration::from_secs(2))
        .await
        .expect("real disconnected state");
    assert!(detected >= 2.0 * AGENT_POLL_INTERVAL.as_secs_f64());
    assert!(started.elapsed().as_secs_f64() >= detected);

    server
        .behavior
        .set_details(&["disconnected", "connected"], "connected");
    let (rehome, second) = driver
        .wait_reconnect_rehome(&agent(), Duration::from_secs(2))
        .await
        .expect("real reconnect");
    assert!(second.generation > first.generation);
    assert!(rehome >= AGENT_POLL_INTERVAL.as_secs_f64());
    let stale = driver
        .kill_connection(&first)
        .await
        .expect_err("stale handle must not kill replacement");
    assert!(stale.to_string().contains("stale connection handle"));
    driver.kill_connection(&second).await.expect("kill new epoch");
    assert_eq!(server.behavior.closes.load(Ordering::SeqCst), 0);
    assert_eq!(server.count("/api/v1/agent/hello"), 2);
    let requests = server.requests();
    let hello = requests
        .iter()
        .find(|request| request.path == "/api/v1/agent/hello")
        .expect("hello request");
    assert_eq!(hello.body["capabilities"], json!(["metadata"]));
    let startup = requests
        .iter()
        .find(|request| request.path == "/api/v1/agent/startup")
        .expect("startup request");
    assert_eq!(startup.body["subsystems"], json!([]));
    assert_eq!(startup.body["expanded_directory"], "");
}

#[tokio::test]
async fn metadata_report_becomes_visible_through_the_real_watch_route() {
    let server = MockServer::start().await;
    let driver = Arc::new(server.driver());
    let watch_driver = Arc::clone(&driver);
    let watch = tokio::spawn(async move {
        watch_driver
            .watch_metadata_visible(&agent(), "k", "v", Duration::from_secs(2))
            .await
    });
    server.wait_for_path("/metadata/watch", 1).await;
    // Let the mock's initial empty projection reach the subscriber before the
    // report. The following frame must be caused by the real POST.
    tokio::time::sleep(Duration::from_millis(50)).await;
    driver
        .write_agent_metadata(&agent(), "k", "v")
        .await
        .expect("real metadata report");
    let visible = tokio::time::timeout(Duration::from_secs(2), watch)
        .await
        .expect("watch join")
        .expect("watch task")
        .expect("visible value");
    assert!(visible >= 0.001);
    let requests = server.requests();
    let report = requests
        .iter()
        .find(|request| request.path == "/api/v1/agent/metadata")
        .expect("metadata POST");
    assert_eq!(report.body["metadata"][0]["key"], "k");
    assert_eq!(report.body["metadata"][0]["value"], "v");
    assert_eq!(report.body["metadata"][0]["age_ms"], 0);
    assert!(report.body["metadata"][0]["collected_at"].is_string());
    assert!(report.body["metadata"][0].get("seq").is_none());
    assert!(report.head.to_ascii_lowercase().contains(TOKEN));
    let credential = requests
        .iter()
        .find(|request| request.path.contains("/credentials"))
        .expect("credential GET");
    assert!(credential.head.to_ascii_lowercase().contains("user-token"));
}

#[tokio::test]
async fn transitions_are_real_alternating_per_workspace_and_errors_are_not_hidden() {
    let server = MockServer::start().await;
    let driver = server.driver();
    let workspaces = vec![workspace(WORKSPACE_ID), workspace(OTHER_WORKSPACE_ID)];
    let driven = driver
        .drive_transitions(&workspaces, 200, Duration::from_millis(40))
        .await
        .expect("accepted transitions");
    let requests: Vec<_> = server
        .requests()
        .into_iter()
        .filter(|request| request.method == "POST" && request.path.ends_with("/builds"))
        .collect();
    assert_eq!(driven, requests.len() as u64);
    assert!(driven >= 4, "the short pump should issue real requests");
    for id in [WORKSPACE_ID, OTHER_WORKSPACE_ID] {
        let transitions: Vec<_> = requests
            .iter()
            .filter(|request| request.path.contains(id))
            .map(|request| request.body["transition"].as_str().unwrap_or_default())
            .collect();
        assert_eq!(transitions.first(), Some(&"stop"));
        for pair in transitions.windows(2) {
            assert_ne!(pair[0], pair[1], "workspace {id} did not alternate");
        }
    }

    server
        .behavior
        .transition_status
        .store(500, Ordering::SeqCst);
    let error = driver
        .drive_transitions(&workspaces[..1], 1, Duration::from_millis(1))
        .await
        .expect_err("failed product transition must fail the call");
    assert!(error.to_string().contains("transition requests failed"));
}

#[tokio::test]
async fn synthetic_publish_has_real_subscribers_and_bounded_values() {
    let server = MockServer::start().await;
    let driver = server.driver();
    let mut stream = driver
        .open_stream(StreamKind::MetadataWatch, AGENT_ID, None)
        .await
        .expect("metadata subscriber");
    server.wait_for_path("/metadata/watch", 1).await;
    tokio::time::sleep(Duration::from_millis(30)).await;
    let payload = vec![b'x'; MAX_SYNTHETIC_PAYLOAD_BYTES * 4];
    let published = driver
        .publish_synthetic(&agent(), 2, &payload)
        .await
        .expect("two real reports");
    assert_eq!(published, 2);

    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    let mut values = Vec::new();
    while tokio::time::Instant::now() < deadline
        && !values.iter().any(|value: &String| value.ends_with("#1"))
    {
        let event = tokio::time::timeout_at(deadline, stream.rx.recv())
            .await
            .expect("watch frame")
            .expect("open watch")
            .expect("watch event");
        if let Some(value) = metadata_event_value(&event, SYNTHETIC_METADATA_KEY)
            .expect("metadata frame")
        {
            assert!(value.len() <= MAX_SYNTHETIC_PAYLOAD_BYTES);
            values.push(value);
        }
    }
    assert!(values.iter().any(|value| value.ends_with("#1")));
    let reports: Vec<_> = server
        .requests()
        .into_iter()
        .filter(|request| request.path == "/api/v1/agent/metadata")
        .collect();
    assert_eq!(reports.len(), 2);
    for report in reports {
        let value = report.body["metadata"][0]["value"]
            .as_str()
            .expect("synthetic value");
        assert!(value.len() <= MAX_SYNTHETIC_PAYLOAD_BYTES);
        assert!(report.body["metadata"][0].get("seq").is_none());
    }
}

#[tokio::test]
async fn synthetic_message_cap_bounds_actual_http_requests() {
    let server = MockServer::start().await;
    let driver = server.driver();
    let published = driver
        .publish_synthetic(&agent(), MAX_SYNTHETIC_MESSAGES + 25, b"x")
        .await
        .expect("capped publish");
    assert_eq!(published, u64::from(MAX_SYNTHETIC_MESSAGES));
    assert_eq!(
        server.count("/api/v1/agent/metadata"),
        MAX_SYNTHETIC_MESSAGES as usize
    );
}

#[tokio::test]
async fn release_closes_the_epoch_and_stops_heartbeats() {
    let server = MockServer::start().await;
    let driver = server.driver();
    let _ = driver.connect_agent(&agent()).await.expect("connect");
    tokio::time::sleep(Duration::from_millis(1_100)).await;
    assert!(server.behavior.heartbeats.load(Ordering::SeqCst) > 0);
    driver.release_agent_sessions().await.expect("release");
    server.wait_for_path("/api/v1/agent/close", 1).await;
    let heartbeats = server.behavior.heartbeats.load(Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(1_100)).await;
    assert_eq!(server.behavior.heartbeats.load(Ordering::SeqCst), heartbeats);
}

#[tokio::test]
async fn release_reports_close_failure_after_stopping_the_heartbeat() {
    let server = MockServer::start().await;
    server.behavior.close_status.store(500, Ordering::SeqCst);
    let driver = server.driver();
    let _ = driver.connect_agent(&agent()).await.expect("connect");
    let error = driver
        .release_agent_sessions()
        .await
        .expect_err("close failure must be visible");
    assert!(error.to_string().contains("cleanup failed"), "{error}");
    let heartbeats = server.behavior.heartbeats.load(Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(1_100)).await;
    assert_eq!(server.behavior.heartbeats.load(Ordering::SeqCst), heartbeats);
}

#[tokio::test]
async fn startup_error_closes_the_already_opened_epoch() {
    let server = MockServer::start().await;
    server
        .behavior
        .startup_status
        .store(500, Ordering::SeqCst);
    let driver = server.driver();
    let _ = driver
        .connect_agent(&agent())
        .await
        .expect_err("startup failure");
    server.wait_for_path("/api/v1/agent/close", 1).await;
    tokio::time::sleep(Duration::from_millis(1_100)).await;
    assert_eq!(server.behavior.heartbeats.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn panic_unwind_drops_the_session_and_attempts_close() {
    let server = MockServer::start().await;
    let driver = server.driver();
    let _ = driver.connect_agent(&agent()).await.expect("connect");
    let unwind = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
        let _driver = driver;
        panic!("gate 120 unwind injection");
    }));
    assert!(unwind.is_err());
    server.wait_for_path("/api/v1/agent/close", 1).await;
    let heartbeats = server.behavior.heartbeats.load(Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(1_100)).await;
    assert_eq!(server.behavior.heartbeats.load(Ordering::SeqCst), heartbeats);
}

#[tokio::test]
async fn reconnect_timeout_kills_the_new_lease_without_a_graceful_close() {
    let server = MockServer::start().await;
    server.behavior.set_details(&[], "disconnected");
    let driver = server.driver();
    let _ = driver
        .wait_reconnect_rehome(&agent(), Duration::from_millis(1_200))
        .await
        .expect_err("product never reconnects");
    assert_eq!(server.behavior.closes.load(Ordering::SeqCst), 0);
    let heartbeats = server.behavior.heartbeats.load(Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(1_100)).await;
    assert_eq!(server.behavior.heartbeats.load(Ordering::SeqCst), heartbeats);
    driver.release_agent_sessions().await.expect("empty release");
    assert_eq!(server.behavior.closes.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn polling_deadlines_and_response_caps_return_without_hanging() {
    let server = MockServer::start().await;
    let driver = server.driver();
    server.behavior.hang_detail.store(true, Ordering::SeqCst);
    let started = tokio::time::Instant::now();
    let result = tokio::time::timeout(
        Duration::from_secs(1),
        driver.wait_disconnect_detected(&agent(), Duration::from_millis(100)),
    )
    .await
    .expect("outer no-hang guard");
    assert!(result.is_err());
    assert!(started.elapsed() < Duration::from_secs(1));

    server.behavior.hang_detail.store(false, Ordering::SeqCst);
    server
        .behavior
        .oversized_credentials
        .store(true, Ordering::SeqCst);
    let error = tokio::time::timeout(Duration::from_secs(2), driver.connect_agent(&agent()))
        .await
        .expect("outer response-cap guard")
        .expect_err("oversized credential response");
    assert!(error.to_string().contains("cap"), "{error}");

    server
        .behavior
        .oversized_credentials
        .store(false, Ordering::SeqCst);
    let started = tokio::time::Instant::now();
    let result = tokio::time::timeout(
        Duration::from_secs(1),
        driver.watch_metadata_visible(&agent(), "absent", "value", Duration::from_millis(100)),
    )
    .await
    .expect("outer watch no-hang guard");
    assert!(result.is_err());
    assert!(started.elapsed() < Duration::from_secs(1));
}

#[tokio::test]
async fn unsupported_dependencies_and_participant_caps_are_honest() {
    let server = MockServer::start().await;
    server
        .behavior
        .credential_status
        .store(404, Ordering::SeqCst);
    let driver = server.driver();
    let error = driver
        .connect_agent(&agent())
        .await
        .expect_err("missing credential");
    assert!(matches!(error, DriverError::Unsupported(_)), "{error}");
    let error = driver
        .ghost_agent_rows()
        .await
        .expect_err("metrics endpoint is not configured");
    assert!(matches!(error, DriverError::Unsupported(_)), "{error}");
    let error = driver
        .open_stream(StreamKind::Notifications, "n", None)
        .await
        .expect_err("deferred notification product");
    assert!(matches!(error, DriverError::Unsupported(_)), "{error}");

    let workspaces: Vec<_> = (0..=MAX_TRANSITION_PARTICIPANTS)
        .map(|index| workspace(&uuid::Uuid::from_u128(index as u128 + 1).to_string()))
        .collect();
    let before = server.requests().len();
    let error = driver
        .drive_transitions(&workspaces, 1, Duration::from_secs(1))
        .await
        .expect_err("participant cap");
    assert!(matches!(error, DriverError::Unsupported(_)), "{error}");
    assert_eq!(server.requests().len(), before);
}

#[tokio::test]
async fn real_agent_log_shape_never_gets_an_invented_payload_seq() {
    let server = MockServer::start().await;
    let driver = server.driver();
    let mut stream = driver
        .open_stream(StreamKind::AgentLogs, AGENT_ID, None)
        .await
        .expect("agent log stream");
    let event = tokio::time::timeout(Duration::from_secs(1), stream.rx.recv())
        .await
        .expect("log frame")
        .expect("open stream")
        .expect("log event");
    assert_eq!(event.id.as_deref(), Some("7004"));
    assert_eq!(event.seq, None);
    let payload: Value = serde_json::from_slice(&event.payload).expect("AgentLog JSON");
    assert_eq!(payload["output"], "line");
    assert!(payload.get("seq").is_none());
}

#[test]
fn synthetic_value_cap_includes_suffix_and_preserves_utf8_boundaries() {
    let value = synthetic_metadata_value(&vec![0xff; MAX_SYNTHETIC_PAYLOAD_BYTES * 2], 42);
    assert!(value.len() <= MAX_SYNTHETIC_PAYLOAD_BYTES);
    assert!(value.ends_with("#42"));
    assert!(value.is_char_boundary(value.len()));
}
