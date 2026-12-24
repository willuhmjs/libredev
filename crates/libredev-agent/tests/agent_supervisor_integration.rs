use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use chrono::Utc;
use libredev_agent::AgentConfig;
use libredev_agent::api::{AgentApi, ApiError};
use libredev_agent_api::{
    Ack, AppHealthRequest, CloseRequest, ConnectionEventsRequest, HeartbeatControl,
    HeartbeatRequest, HeartbeatResponse, HelloRequest, HelloResponse, LifecycleRequest,
    LifecycleResponse, LogBatchRequest, LogBatchResponse, LogLimits, LogSource, LogSourcesResponse,
    Manifest, MetadataRequest, ScriptSpec, ScriptTiming, ScriptTimingsRequest, SecretsAckRequest,
    StartupRequest, StatsRequest, StatsResponse,
};

const OLD_TOKEN: &str = "ldv_ag_aaaaaaaaaaaa_q6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6s";
const PERSISTED_TOKEN: &str = "ldv_ag_cccccccccccc_zc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc0";
const ROTATED_TOKEN: &str = "ldv_ag_eeeeeeeeeeee_7-_v7-_v7-_v7-_v7-_v7-_v7-_v7-_v7-_v7-_v7-8";

struct SupervisorApi {
    directory: PathBuf,
    hello_calls: AtomicUsize,
    manifest_calls: AtomicUsize,
    fail_first_manifest: AtomicBool,
    transient_hello_failure: AtomicBool,
    shutdown_first_heartbeat: AtomicBool,
    heartbeat_calls: AtomicUsize,
    current_token: Mutex<String>,
    rotated_token: Mutex<Option<String>>,
    credential_events: Mutex<Vec<String>>,
    start_script: Mutex<Option<String>>,
    timings: Mutex<Vec<ScriptTiming>>,
    sent_logs: Mutex<Vec<(String, LogBatchRequest)>>,
    closes: Mutex<Vec<CloseRequest>>,
}

impl SupervisorApi {
    fn new(directory: PathBuf) -> Self {
        Self {
            directory,
            hello_calls: AtomicUsize::new(0),
            manifest_calls: AtomicUsize::new(0),
            fail_first_manifest: AtomicBool::new(false),
            transient_hello_failure: AtomicBool::new(true),
            shutdown_first_heartbeat: AtomicBool::new(false),
            heartbeat_calls: AtomicUsize::new(0),
            current_token: Mutex::new(OLD_TOKEN.to_owned()),
            rotated_token: Mutex::new(None),
            credential_events: Mutex::new(Vec::new()),
            start_script: Mutex::new(None),
            timings: Mutex::new(Vec::new()),
            sent_logs: Mutex::new(Vec::new()),
            closes: Mutex::new(Vec::new()),
        }
    }

    fn sent_logs(&self) -> Vec<(String, LogBatchRequest)> {
        self.sent_logs.lock().unwrap().clone()
    }

    fn fail_first_manifest(&self) {
        self.fail_first_manifest.store(true, Ordering::SeqCst);
    }

    fn credential_scenario(&self, start_script: String) {
        self.transient_hello_failure.store(false, Ordering::SeqCst);
        self.shutdown_first_heartbeat.store(true, Ordering::SeqCst);
        *self.rotated_token.lock().unwrap() = Some(ROTATED_TOKEN.to_owned());
        *self.start_script.lock().unwrap() = Some(start_script);
    }

    fn record_credential_event(&self, method: &str) {
        let token = self.current_token.lock().unwrap().clone();
        self.credential_events
            .lock()
            .unwrap()
            .push(format!("{method}:{token}"));
    }

    fn credential_events(&self) -> Vec<String> {
        self.credential_events.lock().unwrap().clone()
    }

    fn timings(&self) -> Vec<ScriptTiming> {
        self.timings.lock().unwrap().clone()
    }

    fn closes(&self) -> Vec<CloseRequest> {
        self.closes.lock().unwrap().clone()
    }
}

#[async_trait]
impl AgentApi for SupervisorApi {
    fn replace_token(&self, token: &str) -> Result<(), ApiError> {
        token.clone_into(&mut self.current_token.lock().unwrap());
        self.record_credential_event("replace");
        Ok(())
    }

    async fn hello(&self, _req: HelloRequest) -> Result<HelloResponse, ApiError> {
        self.record_credential_event("hello");
        let call = self.hello_calls.fetch_add(1, Ordering::SeqCst);
        if call == 1 && self.transient_hello_failure.load(Ordering::SeqCst) {
            return Err(ApiError::Transport("transient hello failure".to_owned()));
        }
        Ok(HelloResponse {
            epoch: u64::try_from(call + 1).unwrap(),
            session_id: "supervisor-test".to_owned(),
            server_time: Utc::now(),
            heartbeat_interval_ms: 1_000,
            stats_interval_ms: 60_000,
            log_limits: LogLimits {
                max_batch_bytes: 3,
                max_line_bytes: 3,
                max_total_bytes: 1_024,
                max_agent_logs: 100,
            },
            features: Vec::new(),
            mesh: None,
            rotated_token: self.rotated_token.lock().unwrap().take(),
        })
    }

    async fn manifest(&self) -> Result<Manifest, ApiError> {
        self.record_credential_event("manifest");
        let call = self.manifest_calls.fetch_add(1, Ordering::SeqCst);
        if call == 0 && self.fail_first_manifest.load(Ordering::SeqCst) {
            return Err(ApiError::Transport("transient manifest failure".to_owned()));
        }
        let scripts = self
            .start_script
            .lock()
            .unwrap()
            .clone()
            .map_or_else(Vec::new, |script| {
                vec![ScriptSpec {
                    id: "credential-check".to_owned(),
                    log_source_id: "credential-check".to_owned(),
                    resource_address: "credential-check".to_owned(),
                    script,
                    run_on_start: true,
                    timeout_ms: 5_000,
                    ..ScriptSpec::default()
                }]
            });
        Ok(Manifest {
            workspace_build_id: "build".to_owned(),
            directory: self.directory.display().to_string(),
            scripts,
            ..Manifest::default()
        })
    }

    async fn startup(&self, _req: StartupRequest) -> Result<Ack, ApiError> {
        self.record_credential_event("startup");
        Ok(Ack::ok())
    }

    async fn heartbeat(&self, _req: HeartbeatRequest) -> Result<HeartbeatResponse, ApiError> {
        let call = self.heartbeat_calls.fetch_add(1, Ordering::SeqCst);
        Ok(HeartbeatResponse {
            next_interval_ms: 1_000,
            control: if self.shutdown_first_heartbeat.load(Ordering::SeqCst) {
                HeartbeatControl::Shutdown
            } else {
                match call {
                    0 => HeartbeatControl::FlushLogs,
                    1 => HeartbeatControl::Reconnect,
                    _ => HeartbeatControl::Shutdown,
                }
            },
            control_payload: None,
        })
    }

    async fn lifecycle(&self, req: LifecycleRequest) -> Result<LifecycleResponse, ApiError> {
        Ok(LifecycleResponse {
            ok: true,
            applied_state: req.state,
        })
    }

    async fn log_sources(&self) -> Result<LogSourcesResponse, ApiError> {
        Ok(LogSourcesResponse {
            sources: Vec::new(),
        })
    }

    async fn create_log_source(&self, source: LogSource) -> Result<LogSource, ApiError> {
        Ok(source)
    }

    async fn send_logs(
        &self,
        source_id: &str,
        req: LogBatchRequest,
    ) -> Result<LogBatchResponse, ApiError> {
        self.sent_logs
            .lock()
            .unwrap()
            .push((source_id.to_owned(), req.clone()));
        Ok(LogBatchResponse {
            accepted: req.seq_len,
            next_seq: req.seq_from + req.seq_len,
            logs_length: i64::try_from(req.seq_len).unwrap(),
            logs_overflowed: false,
        })
    }

    async fn script_timings(&self, req: ScriptTimingsRequest) -> Result<Ack, ApiError> {
        self.timings.lock().unwrap().extend(req.timings);
        Ok(Ack::ok())
    }

    async fn metadata(&self, _req: MetadataRequest) -> Result<Ack, ApiError> {
        Ok(Ack::ok())
    }

    async fn app_health(&self, _req: AppHealthRequest) -> Result<Ack, ApiError> {
        Ok(Ack::ok())
    }

    async fn stats(&self, _req: StatsRequest) -> Result<StatsResponse, ApiError> {
        Ok(StatsResponse {
            report_interval_ms: 60_000,
        })
    }

    async fn connections(&self, _req: ConnectionEventsRequest) -> Result<Ack, ApiError> {
        Ok(Ack::ok())
    }

    async fn secrets_ack(&self, _req: SecretsAckRequest) -> Result<Ack, ApiError> {
        Ok(Ack::ok())
    }

    async fn close(&self, req: CloseRequest) -> Result<Ack, ApiError> {
        self.closes.lock().unwrap().push(req);
        Ok(Ack::ok())
    }
}

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "libredev-agent-supervisor-{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&path).unwrap();
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn config(directory: &Path, token: &str) -> AgentConfig {
    AgentConfig {
        url: "https://control.example".to_owned(),
        token: token.to_owned(),
        identity: None,
        state_dir: directory.to_path_buf(),
        log_dir: directory.join("logs"),
        spool_bytes: 1 << 20,
        allow_insecure: false,
        exit_on_start_error: false,
        mesh_enabled: false,
        mesh_key_file: None,
        mesh_listen: "0.0.0.0:443".to_owned(),
        mesh_endpoints: Vec::new(),
    }
}

#[tokio::test(start_paused = true)]
async fn transient_hello_and_manifest_failures_redial_and_replay_spool_once() {
    let dir = TempDir::new();
    let spool_dir = dir.path().join("log-spool");
    std::fs::create_dir_all(&spool_dir).unwrap();
    std::fs::write(
        spool_dir.join("replay.jsonl"),
        concat!(
            "{\"seq\":0,\"created_at\":\"2026-01-01T00:00:00Z\",\"level\":\"info\",\"output\":\"long\"}\n",
            "{\"seq\":1,\"created_at\":\"2026-01-01T00:00:00Z\",\"level\":\"info\",\"output\":\"ok\"}\n"
        ),
    )
    .unwrap();

    let api = Arc::new(SupervisorApi::new(dir.path().to_path_buf()));
    api.fail_first_manifest();
    let dyn_api: Arc<dyn AgentApi> = api.clone();
    let cfg = config(dir.path(), OLD_TOKEN);

    let result = tokio::time::timeout(
        Duration::from_secs(30),
        libredev_agent::run_with_api(cfg, dyn_api, false),
    )
    .await
    .expect("supervisor did not reach shutdown");
    assert_eq!(result.unwrap(), libredev_agent::EXIT_CLEAN);
    assert_eq!(
        api.hello_calls.load(Ordering::SeqCst),
        4,
        "transient hello failures must be retried inside the supervisor"
    );
    assert_eq!(api.manifest_calls.load(Ordering::SeqCst), 3);

    let sent = api.sent_logs();
    assert_eq!(sent.len(), 1, "unexpected log batches: {sent:?}");
    let (source_id, req) = &sent[0];
    assert_eq!(source_id, "replay");
    assert_eq!((req.seq_from, req.seq_len), (1, 1));
    let outputs: Vec<&str> = req.logs.iter().map(|entry| entry.output.as_str()).collect();
    assert_eq!(outputs, ["ok"]);

    let closes = api.closes();
    assert_eq!(closes.len(), 1, "the signal shutdown closes exactly once");
    assert_eq!(closes[0].epoch, 4);
    assert_eq!(closes[0].exit_code, libredev_agent::EXIT_CLEAN);
    assert_eq!(closes[0].reason, "signal");
}

#[tokio::test]
async fn persisted_and_rotated_tokens_reach_requests_and_child_environment() {
    let dir = TempDir::new();
    let child_output = dir.path().join("child-token");
    std::fs::write(dir.path().join("token"), format!("{PERSISTED_TOKEN}\n")).unwrap();
    let api = Arc::new(SupervisorApi::new(dir.path().to_path_buf()));
    api.credential_scenario(format!(
        "printf '%s' \"$LIBREDEV_AGENT_TOKEN\" > '{}'",
        child_output.display()
    ));
    let dyn_api: Arc<dyn AgentApi> = api.clone();

    let result = tokio::time::timeout(
        Duration::from_secs(30),
        libredev_agent::run_with_api(config(dir.path(), OLD_TOKEN), dyn_api, false),
    )
    .await
    .expect("credential scenario did not reach shutdown");
    assert_eq!(result.unwrap(), libredev_agent::EXIT_CLEAN);

    assert_eq!(
        api.credential_events(),
        vec![
            format!("replace:{PERSISTED_TOKEN}"),
            format!("hello:{PERSISTED_TOKEN}"),
            format!("replace:{ROTATED_TOKEN}"),
            format!("manifest:{ROTATED_TOKEN}"),
            format!("startup:{ROTATED_TOKEN}"),
        ]
    );
    let child_token = std::fs::read_to_string(child_output).unwrap_or_else(|error| {
        panic!(
            "child token was not written: {error}; timings: {:?}",
            api.timings()
        )
    });
    assert_eq!(
        child_token, ROTATED_TOKEN,
        "the start script must inherit the adopted credential"
    );
    assert_eq!(
        std::fs::read_to_string(dir.path().join("token")).unwrap(),
        format!("{ROTATED_TOKEN}\n")
    );
}

#[tokio::test(start_paused = true)]
async fn noncanonical_rotation_is_not_adopted_and_enters_redial() {
    let dir = TempDir::new();
    std::fs::write(dir.path().join("token"), format!("{PERSISTED_TOKEN}\n")).unwrap();
    let api = Arc::new(SupervisorApi::new(dir.path().to_path_buf()));
    api.transient_hello_failure.store(false, Ordering::SeqCst);
    api.shutdown_first_heartbeat.store(true, Ordering::SeqCst);
    *api.rotated_token.lock().unwrap() = Some("not-a-canonical-token".to_owned());
    let dyn_api: Arc<dyn AgentApi> = api.clone();

    let result = tokio::time::timeout(
        Duration::from_secs(30),
        libredev_agent::run_with_api(config(dir.path(), OLD_TOKEN), dyn_api, false),
    )
    .await
    .expect("invalid rotation did not reach the next epoch");
    assert_eq!(result.unwrap(), libredev_agent::EXIT_CLEAN);
    assert_eq!(api.hello_calls.load(Ordering::SeqCst), 2);
    let events = api.credential_events();
    assert!(!events.iter().any(|event| event.contains("not-a-canonical")));
    assert!(
        events
            .iter()
            .filter(|event| event.starts_with("manifest:"))
            .all(|event| event == &format!("manifest:{PERSISTED_TOKEN}"))
    );
    assert_eq!(
        std::fs::read_to_string(dir.path().join("token")).unwrap(),
        format!("{PERSISTED_TOKEN}\n")
    );
    let closes = api.closes();
    assert_eq!(closes.len(), 1, "only the surviving epoch closes");
    assert_eq!(closes[0].epoch, 2);
    assert_eq!(closes[0].reason, "signal");
}

/// Proves the epoch actually serves `<state_dir>/agent.sock` (spec 13) and
/// the graceful close removes it. Real-time runtime: unix-socket IO races
/// the 1s virtual-heartbeat shutdown under `start_paused`.
#[cfg(unix)]
#[tokio::test]
async fn local_api_socket_serves_during_epoch_and_closes_with_it() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::UnixStream;

    // Short path so `<dir>/agent.sock` fits the 104-byte macOS sun_path.
    let id = uuid::Uuid::new_v4().simple().to_string();
    let dir = PathBuf::from("/tmp").join(format!("ldv-s{}", &id[..8]));
    std::fs::create_dir_all(&dir).unwrap();
    let socket = dir.join(libredev_agent::localapi::SOCKET_NAME);

    let api = Arc::new(SupervisorApi::new(dir.clone()));
    api.transient_hello_failure.store(false, Ordering::SeqCst);
    api.shutdown_first_heartbeat.store(true, Ordering::SeqCst);
    let dyn_api: Arc<dyn AgentApi> = api.clone();
    let task = tokio::spawn(libredev_agent::run_with_api(
        config(&dir, OLD_TOKEN),
        dyn_api,
        false,
    ));

    for _ in 0..500 {
        if socket.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        socket.exists(),
        "the epoch must bind <state_dir>/agent.sock"
    );

    let mut stream = UnixStream::connect(&socket).await.unwrap();
    stream.write_all(b"GET / HTTP/1.1\r\n\r\n").await.unwrap();
    let mut response = Vec::new();
    stream.read_to_end(&mut response).await.unwrap();
    let response = String::from_utf8(response).unwrap();
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");

    let code = tokio::time::timeout(Duration::from_secs(30), task)
        .await
        .expect("heartbeat shutdown ends the epoch")
        .expect("supervisor task does not panic")
        .expect("run_with_api returns cleanly");
    assert_eq!(code, libredev_agent::EXIT_CLEAN);
    assert!(
        !socket.exists(),
        "graceful close must remove the local api socket"
    );
    assert_eq!(api.closes()[0].reason, "signal");
    let _ = std::fs::remove_dir_all(&dir);
}
