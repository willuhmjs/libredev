use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use chrono::Utc;
use libredev_agent::api::{AgentApi, ApiError, HttpAgentApi};
use libredev_agent::{connreport, heartbeat, logs};
use libredev_agent_api::{
    Ack, AppHealthRequest, CloseRequest, ConnectionEvent, ConnectionEventsRequest,
    HeartbeatRequest, HeartbeatResponse, HelloRequest, HelloResponse, LifecycleRequest,
    LifecycleResponse, LogBatchRequest, LogBatchResponse, LogLevel, LogLimits, LogSource,
    LogSourcesResponse, Manifest, MetadataRequest, ScriptTimingsRequest, SecretsAckRequest,
    StartupRequest, StatsRequest, StatsResponse,
};
use tokio::sync::{Notify, mpsc, watch};
use tokio::time::Instant;

type BoxFuture<T> = Pin<Box<dyn Future<Output = T> + Send + 'static>>;
type HeartbeatHandler =
    dyn Fn(HeartbeatRequest) -> BoxFuture<Result<HeartbeatResponse, ApiError>> + Send + Sync;
type LogHandler =
    dyn Fn(String, LogBatchRequest) -> BoxFuture<Result<LogBatchResponse, ApiError>> + Send + Sync;
type ConnectionHandler =
    dyn Fn(ConnectionEventsRequest) -> BoxFuture<Result<Ack, ApiError>> + Send + Sync;

#[derive(Default)]
struct StubApi {
    heartbeat: Mutex<Option<Arc<HeartbeatHandler>>>,
    logs: Mutex<Option<Arc<LogHandler>>>,
    connections: Mutex<Option<Arc<ConnectionHandler>>>,
}

impl StubApi {
    fn on_heartbeat(
        &self,
        handler: impl Fn(HeartbeatRequest) -> BoxFuture<Result<HeartbeatResponse, ApiError>>
        + Send
        + Sync
        + 'static,
    ) {
        *self.heartbeat.lock().unwrap() = Some(Arc::new(handler));
    }

    fn on_logs(
        &self,
        handler: impl Fn(String, LogBatchRequest) -> BoxFuture<Result<LogBatchResponse, ApiError>>
        + Send
        + Sync
        + 'static,
    ) {
        *self.logs.lock().unwrap() = Some(Arc::new(handler));
    }

    fn on_connections(
        &self,
        handler: impl Fn(ConnectionEventsRequest) -> BoxFuture<Result<Ack, ApiError>>
        + Send
        + Sync
        + 'static,
    ) {
        *self.connections.lock().unwrap() = Some(Arc::new(handler));
    }
}

fn unexpected<T>(method: &str) -> Result<T, ApiError> {
    Err(ApiError::Transport(format!("unexpected {method} call")))
}

#[async_trait]
impl AgentApi for StubApi {
    async fn hello(&self, _req: HelloRequest) -> Result<HelloResponse, ApiError> {
        unexpected("hello")
    }

    async fn manifest(&self) -> Result<Manifest, ApiError> {
        unexpected("manifest")
    }

    async fn startup(&self, _req: StartupRequest) -> Result<Ack, ApiError> {
        unexpected("startup")
    }

    async fn heartbeat(&self, req: HeartbeatRequest) -> Result<HeartbeatResponse, ApiError> {
        let handler = self.heartbeat.lock().unwrap().clone();
        match handler {
            Some(handler) => handler(req).await,
            None => unexpected("heartbeat"),
        }
    }

    async fn lifecycle(&self, _req: LifecycleRequest) -> Result<LifecycleResponse, ApiError> {
        unexpected("lifecycle")
    }

    async fn log_sources(&self) -> Result<LogSourcesResponse, ApiError> {
        unexpected("log_sources")
    }

    async fn create_log_source(&self, _source: LogSource) -> Result<LogSource, ApiError> {
        unexpected("create_log_source")
    }

    async fn send_logs(
        &self,
        source_id: &str,
        req: LogBatchRequest,
    ) -> Result<LogBatchResponse, ApiError> {
        let handler = self.logs.lock().unwrap().clone();
        match handler {
            Some(handler) => handler(source_id.to_owned(), req).await,
            None => unexpected("send_logs"),
        }
    }

    async fn script_timings(&self, _req: ScriptTimingsRequest) -> Result<Ack, ApiError> {
        unexpected("script_timings")
    }

    async fn metadata(&self, _req: MetadataRequest) -> Result<Ack, ApiError> {
        unexpected("metadata")
    }

    async fn app_health(&self, _req: AppHealthRequest) -> Result<Ack, ApiError> {
        unexpected("app_health")
    }

    async fn stats(&self, _req: StatsRequest) -> Result<StatsResponse, ApiError> {
        unexpected("stats")
    }

    async fn connections(&self, req: ConnectionEventsRequest) -> Result<Ack, ApiError> {
        let handler = self.connections.lock().unwrap().clone();
        match handler {
            Some(handler) => handler(req).await,
            None => unexpected("connections"),
        }
    }

    async fn secrets_ack(&self, _req: SecretsAckRequest) -> Result<Ack, ApiError> {
        unexpected("secrets_ack")
    }

    async fn close(&self, _req: CloseRequest) -> Result<Ack, ApiError> {
        unexpected("close")
    }
}

fn acknowledged(req: &LogBatchRequest) -> LogBatchResponse {
    LogBatchResponse {
        accepted: req.seq_len,
        next_seq: req.seq_from + req.seq_len,
        logs_length: i64::try_from(req.seq_len).unwrap_or(0),
        logs_overflowed: false,
    }
}

fn connection_event(id: &str) -> ConnectionEvent {
    ConnectionEvent {
        id: id.to_owned(),
        action: "connect".to_owned(),
        method: "ssh".to_owned(),
        app_name: String::new(),
        ip: "127.0.0.1".to_owned(),
        status_code: 200,
        reason: None,
        client_session_id: format!("session-{id}"),
        rx_bytes: None,
        tx_bytes: None,
        timestamp: Utc::now(),
    }
}

#[tokio::test(start_paused = true)]
async fn http_request_times_out_when_transport_stalls() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (_stream, _) = listener.accept().await.unwrap();
        tokio::time::sleep(Duration::from_secs(60)).await;
    });
    let api = HttpAgentApi::new(&format!("http://{address}"), "token").unwrap();

    let result = tokio::time::timeout(Duration::from_secs(15), api.manifest()).await;
    server.abort();

    assert!(
        matches!(result, Ok(Err(ApiError::Transport(_)))),
        "a peer that accepts TCP but never answers must hit the client timeout: {result:?}"
    );
}

#[tokio::test]
async fn hanging_heartbeat_counts_toward_lease_loss() {
    let api = Arc::new(StubApi::default());
    api.on_heartbeat(|_| Box::pin(std::future::pending()));
    let (_stop_tx, stop_rx) = watch::channel(false);
    let (control_tx, _control_rx) = mpsc::unbounded_channel();

    let result = tokio::time::timeout(
        Duration::from_millis(500),
        heartbeat::run(
            api,
            7,
            Duration::from_millis(20),
            Instant::now(),
            stop_rx,
            control_tx,
        ),
    )
    .await;

    assert!(
        matches!(
            result,
            Ok(Err(heartbeat::HeartbeatError::LeaseLost { consecutive: 2 }))
        ),
        "two bounded, failed attempts must end the lease: {result:?}"
    );
}

#[tokio::test]
async fn closed_heartbeat_control_channel_ends_the_loop() {
    let api = Arc::new(StubApi::default());
    let (_stop_tx, stop_rx) = watch::channel(false);
    let (control_tx, control_rx) = mpsc::unbounded_channel();
    drop(control_rx);

    let result = tokio::time::timeout(
        Duration::from_millis(100),
        heartbeat::run(
            api,
            7,
            Duration::from_millis(10),
            Instant::now(),
            stop_rx,
            control_tx,
        ),
    )
    .await;

    assert!(
        matches!(result, Ok(Ok(()))),
        "a closed control receiver is a clean lifetime boundary: {result:?}"
    );
}

#[tokio::test(start_paused = true)]
async fn run_and_explicit_flush_are_serialized_per_source() {
    let api = Arc::new(StubApi::default());
    let active = Arc::new(AtomicUsize::new(0));
    let max_active = Arc::new(AtomicUsize::new(0));
    let calls = Arc::new(AtomicUsize::new(0));
    let requests = Arc::new(Mutex::new(Vec::new()));
    let started = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());

    let handler_active = Arc::clone(&active);
    let handler_max_active = Arc::clone(&max_active);
    let handler_calls = Arc::clone(&calls);
    let handler_requests = Arc::clone(&requests);
    let handler_started = Arc::clone(&started);
    let handler_release = Arc::clone(&release);
    api.on_logs(move |_source, req| {
        let active = Arc::clone(&handler_active);
        let max_active = Arc::clone(&handler_max_active);
        let calls = Arc::clone(&handler_calls);
        let requests = Arc::clone(&handler_requests);
        let started = Arc::clone(&handler_started);
        let release = Arc::clone(&handler_release);
        Box::pin(async move {
            let call = calls.fetch_add(1, Ordering::SeqCst);
            let current = active.fetch_add(1, Ordering::SeqCst) + 1;
            max_active.fetch_max(current, Ordering::SeqCst);
            requests.lock().unwrap().push(req.clone());
            if call == 0 {
                started.notify_one();
                release.notified().await;
            }
            active.fetch_sub(1, Ordering::SeqCst);
            Ok(acknowledged(&req))
        })
    });

    let dir =
        std::env::temp_dir().join(format!("libredev-agent-transport-{}", uuid::Uuid::new_v4()));
    let sender = Arc::new(logs::LogSender::new(
        api,
        LogLimits::default(),
        dir,
        1 << 20,
    ));
    let (stop_tx, stop_rx) = watch::channel(false);
    let run_sender = Arc::clone(&sender);
    let run = tokio::spawn(async move { run_sender.run(stop_rx).await });
    assert!(sender.enqueue("source", LogLevel::Info, "one"));
    tokio::time::advance(Duration::from_millis(1_100)).await;
    started.notified().await;
    assert!(sender.enqueue("source", LogLevel::Info, "two"));

    let second_sender = Arc::clone(&sender);
    let second = tokio::spawn(async move { second_sender.force_flush_source("source").await });
    for _ in 0..4 {
        tokio::task::yield_now().await;
    }
    release.notify_waiters();

    assert!(second.await.unwrap());
    let _ = stop_tx.send(true);
    run.await.unwrap();
    assert_eq!(max_active.load(Ordering::SeqCst), 1);

    let requests = requests.lock().unwrap();
    assert_eq!(requests.len(), 2);
    assert_eq!((requests[0].seq_from, requests[0].seq_len), (0, 1));
    assert_eq!((requests[1].seq_from, requests[1].seq_len), (1, 1));
    assert_eq!(requests[0].logs[0].output, "one");
    assert_eq!(requests[1].logs[0].output, "two");
}

#[tokio::test]
async fn failed_connection_report_is_restored_in_order() {
    for negative_ack in [false, true] {
        let api = Arc::new(StubApi::default());
        let calls = Arc::new(AtomicUsize::new(0));
        let requests = Arc::new(Mutex::new(Vec::new()));
        let handler_calls = Arc::clone(&calls);
        let handler_requests = Arc::clone(&requests);
        api.on_connections(move |req| {
            let call = handler_calls.fetch_add(1, Ordering::SeqCst);
            handler_requests.lock().unwrap().push(req);
            Box::pin(async move {
                match (call, negative_ack) {
                    (0, false) => Err(ApiError::Transport("offline".to_owned())),
                    (0, true) => Ok(Ack { ok: false }),
                    _ => Ok(Ack::ok()),
                }
            })
        });
        let reporter = Arc::new(connreport::ConnReporter::new());
        reporter.report(connection_event("one"));
        reporter.report(connection_event("two"));
        let dyn_api: Arc<dyn AgentApi> = api;

        reporter.drain(&dyn_api).await;
        assert!(
            !reporter.is_empty(),
            "a failed batch must remain pending (negative_ack={negative_ack})"
        );

        reporter.drain(&dyn_api).await;
        assert!(reporter.is_empty());
        let requests = requests.lock().unwrap();
        assert_eq!(requests.len(), 2);
        let ids: Vec<&str> = requests[1]
            .events
            .iter()
            .map(|event| event.id.as_str())
            .collect();
        assert_eq!(ids, ["one", "two"]);
    }
}
