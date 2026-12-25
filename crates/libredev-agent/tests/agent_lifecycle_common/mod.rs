#![allow(dead_code)]

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use chrono::Utc;
use libredev_agent::AgentConfig;
use libredev_agent::api::{AgentApi, ApiError, Result};
use libredev_agent::firewall::FirewallReporter;
use libredev_agent::logs::LogSender;
use libredev_agent::scripts::ScriptRunner;
use libredev_agent_api::{
    Ack, AppHealthRequest, CloseRequest, ConnectionEventsRequest, FirewallAction,
    FirewallLogsRequest, FirewallRulesResponse, HeartbeatControl, HeartbeatRequest,
    HeartbeatResponse, HelloRequest, HelloResponse, LifecycleRequest, LifecycleResponse,
    LogBatchRequest, LogBatchResponse, LogLimits, LogSource, LogSourcesResponse, Manifest,
    MetadataRequest, ScriptTimingsRequest, SecretsAckRequest, StartupRequest, StatsRequest,
    StatsResponse,
};

pub const VALID_TOKEN: &str = "ldv_ag_aaaaaaaaaaaa_q6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6s";

pub fn config(state_dir: &Path) -> AgentConfig {
    AgentConfig {
        url: "https://control.example".to_owned(),
        token: VALID_TOKEN.to_owned(),
        identity: None,
        state_dir: state_dir.to_path_buf(),
        log_dir: state_dir.join("logs"),
        spool_bytes: 1 << 20,
        allow_insecure: true,
        exit_on_start_error: false,
        mesh_enabled: false,
        mesh_key_file: None,
        mesh_listen: "0.0.0.0:443".to_owned(),
        mesh_endpoints: Vec::new(),
    }
}

#[derive(Default)]
pub struct TestApi {
    lifecycle_requests: Mutex<Vec<LifecycleRequest>>,
    metadata_requests: Mutex<Vec<MetadataRequest>>,
    metadata_failures: Mutex<usize>,
    app_health_requests: Mutex<Vec<AppHealthRequest>>,
    stats_requests: Mutex<Vec<StatsRequest>>,
    firewall_reports: Mutex<Vec<FirewallLogsRequest>>,
}

impl TestApi {
    pub fn lifecycle_requests(&self) -> Vec<LifecycleRequest> {
        self.lifecycle_requests
            .lock()
            .expect("lifecycle requests lock poisoned")
            .clone()
    }

    pub fn metadata_requests(&self) -> Vec<MetadataRequest> {
        self.metadata_requests
            .lock()
            .expect("metadata requests lock poisoned")
            .clone()
    }

    pub fn fail_metadata_reports(&self, count: usize) {
        *self
            .metadata_failures
            .lock()
            .expect("metadata failures lock poisoned") = count;
    }

    pub fn app_health_requests(&self) -> Vec<AppHealthRequest> {
        self.app_health_requests
            .lock()
            .expect("app health requests lock poisoned")
            .clone()
    }

    pub fn stats_requests(&self) -> Vec<StatsRequest> {
        self.stats_requests
            .lock()
            .expect("stats requests lock poisoned")
            .clone()
    }

    pub fn firewall_reports(&self) -> Vec<FirewallLogsRequest> {
        self.firewall_reports
            .lock()
            .expect("firewall reports lock poisoned")
            .clone()
    }
}

pub const FIREWALL_SESSION_ID: &str = "018f2f6d-7d60-7d6f-8d6f-2f6d7d60d6f2";
pub const FIREWALL_PROCESS_NAME: &str = "libredev-agent";

/// One test-API-backed reporter with the production fresh-engine state:
/// enforcement is disabled, no policy has been published, and the default is
/// nevertheless deny. Non-firewall dial fixtures therefore retain the real
/// intentional fail-open path instead of installing an allow-all policy.
pub fn fail_open_firewall() -> (Arc<TestApi>, Arc<FirewallReporter>) {
    let api = Arc::new(TestApi::default());
    let dyn_api: Arc<dyn AgentApi> = api.clone();
    let reporter = Arc::new(FirewallReporter::new(
        dyn_api,
        FIREWALL_SESSION_ID,
        FIREWALL_PROCESS_NAME,
    ));
    (api, reporter)
}

pub fn assert_fail_open_policy(reporter: &FirewallReporter) {
    let engine = reporter.engine();
    let policy = engine.read().expect("firewall engine lock poisoned").policy();
    assert!(!policy.enabled, "the fixture must keep enforcement disabled");
    assert_eq!(policy.version, 0, "the fixture must be unpublished");
    assert_eq!(
        policy.default_action,
        FirewallAction::Deny,
        "fail-open must not be an allow-all policy"
    );
}

#[async_trait]
impl AgentApi for TestApi {
    async fn hello(&self, _req: HelloRequest) -> Result<HelloResponse> {
        Ok(HelloResponse {
            epoch: 1,
            session_id: "test".to_owned(),
            server_time: Utc::now(),
            heartbeat_interval_ms: 20_000,
            stats_interval_ms: 60_000,
            log_limits: LogLimits::default(),
            features: Vec::new(),
            mesh: None,
            rotated_token: None,
        })
    }

    async fn manifest(&self) -> Result<Manifest> {
        Ok(Manifest::default())
    }

    async fn startup(&self, _req: StartupRequest) -> Result<Ack> {
        Ok(Ack::ok())
    }

    async fn heartbeat(&self, _req: HeartbeatRequest) -> Result<HeartbeatResponse> {
        Ok(HeartbeatResponse {
            next_interval_ms: 20_000,
            control: HeartbeatControl::None,
            control_payload: None,
        })
    }

    async fn lifecycle(&self, req: LifecycleRequest) -> Result<LifecycleResponse> {
        let state = req.state;
        self.lifecycle_requests
            .lock()
            .expect("lifecycle requests lock poisoned")
            .push(req);
        Ok(LifecycleResponse {
            ok: true,
            applied_state: state,
        })
    }

    async fn log_sources(&self) -> Result<LogSourcesResponse> {
        Ok(LogSourcesResponse {
            sources: Vec::new(),
        })
    }

    async fn create_log_source(&self, source: LogSource) -> Result<LogSource> {
        Ok(source)
    }

    async fn send_logs(&self, _source_id: &str, req: LogBatchRequest) -> Result<LogBatchResponse> {
        Ok(LogBatchResponse {
            accepted: req.seq_len,
            next_seq: req.seq_from + req.seq_len,
            logs_length: i64::try_from(req.seq_len).unwrap_or(0),
            logs_overflowed: false,
        })
    }

    async fn script_timings(&self, _req: ScriptTimingsRequest) -> Result<Ack> {
        Ok(Ack::ok())
    }

    async fn metadata(&self, req: MetadataRequest) -> Result<Ack> {
        self.metadata_requests
            .lock()
            .expect("metadata requests lock poisoned")
            .push(req);
        let mut failures = self
            .metadata_failures
            .lock()
            .expect("metadata failures lock poisoned");
        if *failures > 0 {
            *failures -= 1;
            return Err(ApiError::Transport("injected metadata failure".to_owned()));
        }
        Ok(Ack::ok())
    }

    async fn app_health(&self, req: AppHealthRequest) -> Result<Ack> {
        self.app_health_requests
            .lock()
            .expect("app health requests lock poisoned")
            .push(req);
        Ok(Ack::ok())
    }

    async fn firewall_rules(&self) -> Result<FirewallRulesResponse> {
        Ok(FirewallRulesResponse::default())
    }

    async fn report_firewall_logs(&self, req: FirewallLogsRequest) -> Result<Ack> {
        self.firewall_reports
            .lock()
            .expect("firewall reports lock poisoned")
            .push(req);
        Ok(Ack::ok())
    }

    async fn stats(&self, req: StatsRequest) -> Result<StatsResponse> {
        self.stats_requests
            .lock()
            .expect("stats requests lock poisoned")
            .push(req);
        Ok(StatsResponse {
            report_interval_ms: 60_000,
        })
    }

    async fn connections(&self, _req: ConnectionEventsRequest) -> Result<Ack> {
        Ok(Ack::ok())
    }

    async fn secrets_ack(&self, _req: SecretsAckRequest) -> Result<Ack> {
        Ok(Ack::ok())
    }

    async fn close(&self, _req: CloseRequest) -> Result<Ack> {
        Ok(Ack::ok())
    }
}

pub struct TempDir {
    path: PathBuf,
}

impl TempDir {
    pub fn new(label: &str) -> Self {
        let path =
            std::env::temp_dir().join(format!("libredev-agent-{label}-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&path).expect("create test directory");
        Self { path }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

pub struct Harness {
    pub api: Arc<TestApi>,
    pub dyn_api: Arc<dyn AgentApi>,
    pub sender: Arc<LogSender>,
    pub runner: Arc<ScriptRunner>,
    pub dir: TempDir,
}

pub fn harness(label: &str) -> Harness {
    let dir = TempDir::new(label);
    let api = Arc::new(TestApi::default());
    let dyn_api: Arc<dyn AgentApi> = api.clone();
    let sender = Arc::new(LogSender::new(
        dyn_api.clone(),
        LogLimits::default(),
        dir.path().join("spool"),
        1 << 20,
    ));
    let runner = Arc::new(ScriptRunner::new(
        dyn_api.clone(),
        sender.clone(),
        dir.path().join("logs"),
        dir.path().join("script-data"),
    ));
    Harness {
        api,
        dyn_api,
        sender,
        runner,
        dir,
    }
}
