#![allow(clippy::pedantic)]

use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use futures::{Stream, StreamExt as _};
use libredev_proto::provisioner::v1 as pb;
use libredev_proto::provisioner::v1::provisioner_daemon_server::{
    ProvisionerDaemon, ProvisionerDaemonServer,
};
use libredev_provisionerd::session::{
    LogSink, Provisioner, ProvisionerError, ProvisionerResult, ProvisionerSession,
};
use libredev_provisionerd::{DaemonConfig, DaemonError, run_daemon};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio_stream::wrappers::{ReceiverStream, TcpListenerStream};
use tokio_util::sync::CancellationToken;
use tonic::transport::Server;
use tonic::{Request, Response, Status, Streaming};

const TOKEN: &str = "ldv_pr_0196e2c0abcd_q6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6s";

type ServiceStream<T> = Pin<Box<dyn Stream<Item = Result<T, Status>> + Send + 'static>>;
type DaemonTask = JoinHandle<Result<(), DaemonError>>;

#[derive(Default)]
struct State {
    acquire_calls: AtomicUsize,
    update_calls: AtomicUsize,
    complete_calls: AtomicUsize,
    fail_calls: AtomicUsize,
    sessions: AtomicUsize,
    init_calls: AtomicUsize,
    parse_calls: AtomicUsize,
    plan_calls: AtomicUsize,
    apply_calls: AtomicUsize,
    graph_calls: AtomicUsize,
    first_acquire: Mutex<Option<mpsc::Sender<pb::AcquiredJob>>>,
    updates: Mutex<Vec<pb::JobUpdate>>,
    reconnected_updates: Mutex<Vec<pb::JobUpdate>>,
    completed: Mutex<Vec<pb::CompletedJob>>,
    failed: Mutex<Vec<pb::FailedJob>>,
    /// `omit_module_files` flags seen by `init`, in call order.
    init_omits: Mutex<Vec<bool>>,
    /// Bytes reassembled from `UploadFile` piece streams.
    uploaded: Mutex<Vec<Vec<u8>>>,
    upload_refs: Mutex<Vec<pb::FileRef>>,
    module_archive_mode: AtomicUsize,
}

impl State {
    async fn send_on_first_acquire(&self, job: pb::AcquiredJob) {
        let sender = self
            .first_acquire
            .lock()
            .expect("acquire sender lock")
            .clone()
            .expect("first acquire stream");
        sender.send(job).await.expect("send second job");
    }

    fn clear_first_acquire(&self) {
        self.first_acquire
            .lock()
            .expect("acquire sender lock")
            .take();
    }
}

struct TestService {
    state: Arc<State>,
    job: pb::AcquiredJob,
    drop_first_update: bool,
    required_variables_for: Option<String>,
    terminal_failures: usize,
    upload_fails: bool,
    upload_bad_hash: bool,
    upload_bad_kind: bool,
}

impl TestService {
    fn new(state: Arc<State>, job: pb::AcquiredJob) -> Self {
        Self {
            state,
            job,
            drop_first_update: false,
            required_variables_for: None,
            terminal_failures: 0,
            upload_fails: false,
            upload_bad_hash: false,
            upload_bad_kind: false,
        }
    }

    fn record_update(&self, update: pb::JobUpdate) {
        self.state
            .updates
            .lock()
            .expect("updates lock")
            .push(update);
    }
}

#[tonic::async_trait]
impl ProvisionerDaemon for TestService {
    type AcquireJobsStream = ServiceStream<pb::AcquiredJob>;
    type UpdateJobStream = ServiceStream<pb::JobSignal>;
    type DownloadFileStream = ServiceStream<pb::FileChunk>;

    async fn acquire_jobs(
        &self,
        request: Request<Streaming<pb::AcquireControl>>,
    ) -> Result<Response<Self::AcquireJobsStream>, Status> {
        let call = self.state.acquire_calls.fetch_add(1, Ordering::SeqCst);
        let (sender, receiver) = mpsc::channel(8);
        if call == 0 {
            sender.send(self.job.clone()).await.expect("buffer job");
            *self
                .state
                .first_acquire
                .lock()
                .expect("acquire sender lock") = Some(sender.clone());
        }
        let mut controls = request.into_inner();
        tokio::spawn(async move {
            while let Some(Ok(control)) = controls.next().await {
                if matches!(
                    control.control,
                    Some(pb::acquire_control::Control::Cancel(_))
                ) {
                    break;
                }
            }
            drop(sender);
        });
        Ok(Response::new(Box::pin(
            ReceiverStream::new(receiver).map(Ok::<_, Status>),
        )))
    }

    async fn update_job(
        &self,
        request: Request<Streaming<pb::JobUpdate>>,
    ) -> Result<Response<Self::UpdateJobStream>, Status> {
        let call = self.state.update_calls.fetch_add(1, Ordering::SeqCst);
        let mut inbound = request.into_inner();
        let first = inbound
            .next()
            .await
            .ok_or_else(|| Status::invalid_argument("empty update stream"))??;
        self.record_update(first.clone());
        if call > 0 {
            self.state
                .reconnected_updates
                .lock()
                .expect("reconnected updates lock")
                .push(first.clone());
        }
        if self.required_variables_for.as_deref() == Some(first.job_id.as_str()) {
            return Err(Status::failed_precondition(
                "REQUIRED_TEMPLATE_VARIABLES: region",
            ));
        }

        if self.drop_first_update && call == 0 {
            let (sender, receiver) = mpsc::channel(8);
            sender
                .send(Ok(pb::JobSignal::default()))
                .await
                .expect("buffer initial signal");
            let state = Arc::clone(&self.state);
            tokio::spawn(async move {
                while let Some(message) = inbound.next().await {
                    match message {
                        Ok(update) => {
                            let schema =
                                !update.template_variables.is_empty() || !update.readme.is_empty();
                            state.updates.lock().expect("updates lock").push(update);
                            if schema {
                                let _ = sender
                                    .send(Err(Status::unavailable("scripted update disconnect")))
                                    .await;
                                break;
                            }
                            if sender.send(Ok(pb::JobSignal::default())).await.is_err() {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
            });
            return Ok(Response::new(Box::pin(ReceiverStream::new(receiver))));
        }

        let (sender, receiver) = mpsc::channel(8);
        let state = Arc::clone(&self.state);
        tokio::spawn(async move {
            if sender.send(Ok(pb::JobSignal::default())).await.is_err() {
                return;
            }
            while let Some(message) = inbound.next().await {
                match message {
                    Ok(update) => {
                        state.updates.lock().expect("updates lock").push(update);
                        if sender.send(Ok(pb::JobSignal::default())).await.is_err() {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
        });
        Ok(Response::new(Box::pin(ReceiverStream::new(receiver))))
    }

    async fn fail_job(&self, request: Request<pb::FailedJob>) -> Result<Response<()>, Status> {
        let call = self.state.fail_calls.fetch_add(1, Ordering::SeqCst);
        if call < self.terminal_failures {
            return Err(Status::unavailable("scripted FailJob disconnect"));
        }
        self.state
            .failed
            .lock()
            .expect("failed jobs lock")
            .push(request.into_inner());
        Ok(Response::new(()))
    }

    async fn complete_job(
        &self,
        request: Request<pb::CompletedJob>,
    ) -> Result<Response<()>, Status> {
        let call = self.state.complete_calls.fetch_add(1, Ordering::SeqCst);
        if call < self.terminal_failures {
            return Err(Status::unavailable("scripted CompleteJob disconnect"));
        }
        self.state
            .completed
            .lock()
            .expect("completed jobs lock")
            .push(request.into_inner());
        Ok(Response::new(()))
    }

    async fn upload_file(
        &self,
        request: Request<Streaming<pb::FileChunk>>,
    ) -> Result<Response<pb::FileRef>, Status> {
        use sha2::Digest as _;

        if self.upload_fails {
            return Err(Status::unavailable("scripted upload outage"));
        }
        let mut inbound = request.into_inner();
        let header = match inbound.next().await {
            Some(Ok(pb::FileChunk {
                chunk: Some(pb::file_chunk::Chunk::Header(header)),
            })) => header,
            Some(Ok(_)) | None => {
                return Err(Status::invalid_argument("first chunk must be the header"));
            }
            Some(Err(status)) => return Err(status),
        };
        if header.kind != pb::FileKind::ModuleArchive as i32 {
            return Err(Status::invalid_argument("unexpected file kind"));
        }
        let mut data = Vec::new();
        let mut next_piece = 0i32;
        while let Some(chunk) = inbound.next().await {
            match chunk?.chunk {
                Some(pb::file_chunk::Chunk::Piece(piece)) => {
                    if piece.piece_index != next_piece {
                        return Err(Status::invalid_argument("out-of-order chunk piece"));
                    }
                    next_piece += 1;
                    data.extend_from_slice(&piece.data);
                }
                _ => return Err(Status::invalid_argument("unexpected chunk after header")),
            }
        }
        if next_piece != header.chunks
            || usize::try_from(header.size) != Ok(data.len())
            || data.is_empty()
        {
            return Err(Status::invalid_argument("chunk coverage mismatch"));
        }
        let mut sha256 = sha2::Sha256::digest(&data).to_vec();
        if self.upload_bad_hash {
            sha256.iter_mut().for_each(|byte| *byte = !*byte);
        }
        let reference = pb::FileRef {
            sha256,
            kind: if self.upload_bad_kind {
                pb::FileKind::Unspecified as i32
            } else {
                pb::FileKind::ModuleArchive as i32
            },
        };
        self.state
            .uploaded
            .lock()
            .expect("uploaded lock")
            .push(data);
        self.state
            .upload_refs
            .lock()
            .expect("upload refs lock")
            .push(reference.clone());
        Ok(Response::new(reference))
    }

    async fn download_file(
        &self,
        _request: Request<pb::FileRef>,
    ) -> Result<Response<Self::DownloadFileStream>, Status> {
        Err(Status::unimplemented("not used by transport tests"))
    }
}

struct Harness {
    addr: SocketAddr,
    state: Arc<State>,
    server_shutdown: CancellationToken,
    server: JoinHandle<()>,
}

impl Harness {
    async fn start(service: TestService) -> Self {
        let state = Arc::clone(&service.state);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind test server");
        let addr = listener.local_addr().expect("test server address");
        let server_shutdown = CancellationToken::new();
        let shutdown = server_shutdown.clone();
        let server = tokio::spawn(async move {
            Server::builder()
                .add_service(ProvisionerDaemonServer::new(service))
                .serve_with_incoming_shutdown(TcpListenerStream::new(listener), async move {
                    shutdown.cancelled().await;
                })
                .await
                .expect("test server");
        });
        Self {
            addr,
            state,
            server_shutdown,
            server,
        }
    }

    fn spawn_daemon(&self, provisioner: Arc<dyn Provisioner>) -> (DaemonTask, CancellationToken) {
        let mut config = DaemonConfig::new(format!("http://{}", self.addr), TOKEN, "transport");
        config.update_interval = Duration::from_millis(20);
        config.log_flush_interval = Duration::from_millis(10);
        config.force_cancel_interval = Duration::from_millis(200);
        let shutdown = CancellationToken::new();
        let daemon_shutdown = shutdown.clone();
        let task =
            tokio::spawn(async move { run_daemon(config, provisioner, daemon_shutdown).await });
        (task, shutdown)
    }

    async fn stop(self, daemon: DaemonTask, daemon_shutdown: CancellationToken) {
        self.state.clear_first_acquire();
        daemon_shutdown.cancel();
        let mut daemon = daemon;
        match tokio::time::timeout(Duration::from_secs(5), &mut daemon).await {
            Ok(task) => {
                task.expect("daemon task").expect("daemon result");
            }
            Err(_elapsed) => {
                // Abort instead of detaching: a leaked task would keep the
                // runtime's teardown blocked after this test fails.
                daemon.abort();
                panic!("daemon did not shut down within 5s");
            }
        }
        self.server_shutdown.cancel();
        let mut server = self.server;
        match tokio::time::timeout(Duration::from_secs(5), &mut server).await {
            Ok(task) => {
                task.expect("server task");
            }
            Err(_elapsed) => {
                server.abort();
                panic!("server did not shut down within 5s");
            }
        }
    }
}

struct FakeProvisioner {
    state: Arc<State>,
    fail_init: bool,
    wait_for_reconnect: bool,
}

#[async_trait]
impl Provisioner for FakeProvisioner {
    async fn session(&self, _cfg: pb::Config) -> Box<dyn ProvisionerSession> {
        self.state.sessions.fetch_add(1, Ordering::SeqCst);
        Box::new(FakeSession {
            state: Arc::clone(&self.state),
            fail_init: self.fail_init,
            wait_for_reconnect: self.wait_for_reconnect,
        })
    }
}

struct FakeSession {
    state: Arc<State>,
    fail_init: bool,
    wait_for_reconnect: bool,
}

#[async_trait]
impl ProvisionerSession for FakeSession {
    async fn init(
        &mut self,
        req: pb::InitRequest,
        _log: LogSink,
        _cancel: CancellationToken,
    ) -> ProvisionerResult<pb::InitComplete> {
        use sha2::Digest as _;

        self.state.init_calls.fetch_add(1, Ordering::SeqCst);
        self.state
            .init_omits
            .lock()
            .expect("init omits lock")
            .push(req.omit_module_files);
        if self.fail_init {
            Err(ProvisionerError::job("scripted init failure"))
        } else if req.omit_module_files {
            Ok(pb::InitComplete::default())
        } else {
            let archive = module_archive_bytes();
            let mut hash = sha2::Sha256::digest(&archive).to_vec();
            let (module_archive, module_files_hash) =
                match self.state.module_archive_mode.load(Ordering::SeqCst) {
                    1 => {
                        hash[0] = !hash[0];
                        (archive, hash)
                    }
                    2 => (archive, Vec::new()),
                    3 => (Vec::new(), hash),
                    4 => (Vec::new(), Vec::new()),
                    _ => (archive, hash),
                };
            Ok(pb::InitComplete {
                module_archive,
                module_files_hash,
                ..Default::default()
            })
        }
    }

    async fn parse(
        &mut self,
        _req: pb::ParseRequest,
        _log: LogSink,
        _cancel: CancellationToken,
    ) -> ProvisionerResult<pb::ParseComplete> {
        self.state.parse_calls.fetch_add(1, Ordering::SeqCst);
        if self.wait_for_reconnect {
            Ok(pb::ParseComplete {
                template_variables: vec![pb::TemplateVariable {
                    name: "region".into(),
                    ..Default::default()
                }],
                readme: b"schema".to_vec(),
                ..Default::default()
            })
        } else {
            Ok(pb::ParseComplete::default())
        }
    }

    async fn plan(
        &mut self,
        _req: pb::PlanRequest,
        log: LogSink,
        _cancel: CancellationToken,
    ) -> ProvisionerResult<pb::PlanComplete> {
        self.state.plan_calls.fetch_add(1, Ordering::SeqCst);
        if self.wait_for_reconnect {
            log.send(pb::Log {
                output: "before-reconnect".into(),
                ..Default::default()
            })
            .await
            .expect("send before log");
            let reconnected = tokio::time::timeout(Duration::from_secs(2), async {
                while self.state.update_calls.load(Ordering::SeqCst) < 2 {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .is_ok();
            if !reconnected {
                return Err(ProvisionerError::job("update stream did not reconnect"));
            }
            log.send(pb::Log {
                output: "after-reconnect".into(),
                ..Default::default()
            })
            .await
            .expect("send after log");
        }
        Ok(pb::PlanComplete::default())
    }

    async fn apply(
        &mut self,
        _req: pb::ApplyRequest,
        _log: LogSink,
        _cancel: CancellationToken,
    ) -> ProvisionerResult<pb::ApplyComplete> {
        self.state.apply_calls.fetch_add(1, Ordering::SeqCst);
        Ok(pb::ApplyComplete::default())
    }

    async fn graph(
        &mut self,
        _req: pb::GraphRequest,
        _log: LogSink,
        _cancel: CancellationToken,
    ) -> ProvisionerResult<pb::GraphComplete> {
        self.state.graph_calls.fetch_add(1, Ordering::SeqCst);
        Ok(pb::GraphComplete::default())
    }
}

fn job(job_id: &str) -> pb::AcquiredJob {
    pb::AcquiredJob {
        job_id: job_id.into(),
        r#type: Some(pb::acquired_job::Type::WorkspaceBuild(
            pb::WorkspaceBuildJob::default(),
        )),
        ..Default::default()
    }
}

fn fake(state: &Arc<State>) -> Arc<FakeProvisioner> {
    Arc::new(FakeProvisioner {
        state: Arc::clone(state),
        fail_init: false,
        wait_for_reconnect: false,
    })
}

async fn wait_for(mut condition: impl FnMut() -> bool) {
    tokio::time::timeout(Duration::from_secs(5), async {
        while !condition() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("condition timeout");
}

/// Multi-piece archive payload: exercises header, piece hashing, and chunk
/// reassembly on the upload path.
fn module_archive_bytes() -> Vec<u8> {
    let mut bytes = Vec::with_capacity(libredev_provisionerd::service::FILE_CHUNK_BYTES * 2 + 7);
    for i in 0..bytes.capacity() {
        bytes.push((i % 251) as u8);
    }
    bytes
}

fn import_job(job_id: &str) -> pb::AcquiredJob {
    pb::AcquiredJob {
        job_id: job_id.into(),
        r#type: Some(pb::acquired_job::Type::TemplateImport(
            pb::TemplateImportJob::default(),
        )),
        ..Default::default()
    }
}

#[tokio::test]
async fn template_import_uploads_module_archive_before_completing() {
    let state = Arc::new(State::default());
    let harness =
        Harness::start(TestService::new(Arc::clone(&state), import_job("import-1"))).await;
    let (daemon, daemon_shutdown) = harness.spawn_daemon(fake(&state));
    wait_for(|| state.completed.lock().expect("completed lock").len() == 1).await;

    assert_eq!(
        *state.init_omits.lock().expect("init omits lock"),
        vec![false],
        "import jobs request the archive"
    );
    let uploaded = state.uploaded.lock().expect("uploaded lock").remove(0);
    let archive = module_archive_bytes();
    use sha2::Digest as _;
    assert_eq!(uploaded, archive, "all chunks reassemble the archive");
    assert!(
        uploaded.len() > libredev_provisionerd::service::FILE_CHUNK_BYTES,
        "payload spans multiple pieces"
    );

    let completed = state.completed.lock().expect("completed lock").remove(0);
    match completed.r#type {
        Some(pb::completed_job::Type::TemplateImport(import)) => {
            let module_files = import.module_files.expect("reference after upload");
            assert_eq!(module_files.kind, pb::FileKind::ModuleArchive as i32);
            assert_eq!(module_files.sha256, sha2::Sha256::digest(&archive).to_vec());
        }
        other => panic!("expected template import completion, got {other:?}"),
    }
    assert!(state.failed.lock().expect("failed lock").is_empty());
    harness.stop(daemon, daemon_shutdown).await;
}

#[tokio::test]
async fn template_import_upload_rpc_failure_fails_the_job_without_a_reference() {
    let state = Arc::new(State::default());
    let mut service = TestService::new(Arc::clone(&state), import_job("import-2"));
    service.upload_fails = true;
    let harness = Harness::start(service).await;
    let (daemon, daemon_shutdown) = harness.spawn_daemon(fake(&state));
    wait_for(|| state.failed.lock().expect("failed lock").len() == 1).await;

    let failed = state.failed.lock().expect("failed lock").remove(0);
    assert!(
        failed.error.contains("module archive upload failed"),
        "{}",
        failed.error
    );
    assert!(state.completed.lock().expect("completed lock").is_empty());
    harness.stop(daemon, daemon_shutdown).await;
}

#[tokio::test]
async fn template_import_rejects_a_mismatched_upload_reference() {
    for bad_kind in [false, true] {
        let state = Arc::new(State::default());
        let mut service = TestService::new(Arc::clone(&state), import_job("import-3"));
        service.upload_bad_hash = !bad_kind;
        service.upload_bad_kind = bad_kind;
        let harness = Harness::start(service).await;
        let (daemon, daemon_shutdown) = harness.spawn_daemon(fake(&state));
        wait_for(|| state.failed.lock().expect("failed lock").len() == 1).await;

        let failed = state.failed.lock().expect("failed lock").remove(0);
        assert!(
            failed.error.contains("mismatched file reference"),
            "bad_kind={bad_kind}: {}",
            failed.error
        );
        assert!(state.completed.lock().expect("completed lock").is_empty());
        harness.stop(daemon, daemon_shutdown).await;
    }
}

#[tokio::test]
async fn template_import_rejects_invalid_module_archive_hashes() {
    for (mode, expected) in [
        (1, "module archive bytes do not match the reported hash"),
        (2, "module archive bytes without a hash"),
        (3, "module archive hash without archive bytes"),
    ] {
        let state = Arc::new(State::default());
        state.module_archive_mode.store(mode, Ordering::SeqCst);
        let harness = Harness::start(TestService::new(
            Arc::clone(&state),
            import_job("invalid-archive"),
        ))
        .await;
        let (daemon, daemon_shutdown) = harness.spawn_daemon(fake(&state));
        wait_for(|| state.failed.lock().expect("failed lock").len() == 1).await;

        let failed = state.failed.lock().expect("failed lock").remove(0);
        assert!(
            failed.error.contains(expected),
            "mode={mode}: {}",
            failed.error
        );
        assert!(state.completed.lock().expect("completed lock").is_empty());
        assert!(state.uploaded.lock().expect("uploaded lock").is_empty());
        harness.stop(daemon, daemon_shutdown).await;
    }
}

#[tokio::test]
async fn template_import_completes_without_a_reference_for_an_empty_payload() {
    let state = Arc::new(State::default());
    state.module_archive_mode.store(4, Ordering::SeqCst);
    let harness = Harness::start(TestService::new(
        Arc::clone(&state),
        import_job("empty-archive"),
    ))
    .await;
    let (daemon, daemon_shutdown) = harness.spawn_daemon(fake(&state));
    wait_for(|| state.completed.lock().expect("completed lock").len() == 1).await;

    // An empty archive with an empty hash is "no module cache": the upload
    // is skipped entirely and the completion carries no file reference.
    let completed = state.completed.lock().expect("completed lock").remove(0);
    match completed.r#type {
        Some(pb::completed_job::Type::TemplateImport(import)) => {
            assert!(import.module_files.is_none(), "no bytes, no reference");
        }
        other => panic!("expected template import completion, got {other:?}"),
    }
    assert!(state.uploaded.lock().expect("uploaded lock").is_empty());
    assert!(
        state
            .upload_refs
            .lock()
            .expect("upload refs lock")
            .is_empty()
    );
    assert!(state.failed.lock().expect("failed lock").is_empty());
    harness.stop(daemon, daemon_shutdown).await;
}

#[tokio::test]
async fn workspace_build_jobs_omit_the_module_archive() {
    let state = Arc::new(State::default());
    let harness = Harness::start(TestService::new(Arc::clone(&state), job("build-1"))).await;
    let (daemon, daemon_shutdown) = harness.spawn_daemon(fake(&state));
    wait_for(|| state.completed.lock().expect("completed lock").len() == 1).await;

    assert_eq!(
        *state.init_omits.lock().expect("init omits lock"),
        vec![true],
        "only template import consumes the archive"
    );
    assert!(state.uploaded.lock().expect("uploaded lock").is_empty());
    assert!(
        state
            .upload_refs
            .lock()
            .expect("upload refs lock")
            .is_empty()
    );
    harness.stop(daemon, daemon_shutdown).await;
}

#[tokio::test]
async fn update_disconnect_resumes_without_replaying_steps() {
    let state = Arc::new(State::default());
    let mut imported = job("job-1");
    imported.r#type = Some(pb::acquired_job::Type::TemplateImport(
        pb::TemplateImportJob::default(),
    ));
    let mut service = TestService::new(Arc::clone(&state), imported);
    service.drop_first_update = true;
    let harness = Harness::start(service).await;
    let provisioner = Arc::new(FakeProvisioner {
        state: Arc::clone(&state),
        fail_init: false,
        wait_for_reconnect: true,
    });
    let (daemon, shutdown) = harness.spawn_daemon(provisioner);

    // Hard deadline for the whole scenario: a regression in the update
    // resume path must fail this test, never hang it. Every await inside
    // carries a shorter timeout; this bounds the total, and teardown runs
    // unconditionally so no task outlives the deadline.
    let scenario = tokio::time::timeout(Duration::from_secs(15), resume_scenario(&state)).await;
    harness.stop(daemon, shutdown).await;
    scenario.expect("update resume scenario did not finish within its deadline");
}

async fn resume_scenario(state: &State) {
    wait_for(|| {
        !state
            .completed
            .lock()
            .expect("completed jobs lock")
            .is_empty()
    })
    .await;
    assert!(state.update_calls.load(Ordering::SeqCst) >= 2);
    assert_eq!(state.acquire_calls.load(Ordering::SeqCst), 1);
    assert_eq!(state.sessions.load(Ordering::SeqCst), 1);
    assert_eq!(state.init_calls.load(Ordering::SeqCst), 1);
    assert_eq!(state.parse_calls.load(Ordering::SeqCst), 1);
    assert_eq!(state.plan_calls.load(Ordering::SeqCst), 1);
    assert_eq!(state.apply_calls.load(Ordering::SeqCst), 0);
    assert_eq!(state.graph_calls.load(Ordering::SeqCst), 1);
    let outputs: Vec<String> = {
        let updates = state.updates.lock().expect("updates lock");
        updates
            .iter()
            .flat_map(|update| update.logs.iter())
            .map(|log| log.output.clone())
            .collect()
    };
    let (has_region, has_schema) = {
        let updates = state
            .reconnected_updates
            .lock()
            .expect("reconnected updates lock");
        let has_region = updates.iter().any(|update| {
            update
                .template_variables
                .iter()
                .any(|variable| variable.name == "region")
        });
        let has_schema = updates
            .iter()
            .any(|update| update.readme.as_slice() == b"schema");
        (has_region, has_schema)
    };
    assert!(outputs.iter().any(|output| output == "before-reconnect"));
    assert!(outputs.iter().any(|output| output == "after-reconnect"));
    assert!(has_region, "parse variables must survive the disconnect");
    assert!(has_schema, "parse readme must survive the disconnect");
    assert!(state.failed.lock().expect("failed jobs lock").is_empty());
}

#[tokio::test]
async fn complete_job_retries_beyond_four_transient_failures() {
    let state = Arc::new(State::default());
    let mut service = TestService::new(Arc::clone(&state), job("job-1"));
    service.terminal_failures = 6;
    let harness = Harness::start(service).await;
    let (daemon, shutdown) = harness.spawn_daemon(fake(&state));

    wait_for(|| {
        !state
            .completed
            .lock()
            .expect("completed jobs lock")
            .is_empty()
    })
    .await;
    assert_eq!(state.complete_calls.load(Ordering::SeqCst), 7);
    assert_eq!(state.sessions.load(Ordering::SeqCst), 1);
    assert!(state.failed.lock().expect("failed jobs lock").is_empty());
    harness.stop(daemon, shutdown).await;
}

#[tokio::test]
async fn fail_job_retries_beyond_four_transient_failures() {
    let state = Arc::new(State::default());
    let mut service = TestService::new(Arc::clone(&state), job("job-1"));
    service.terminal_failures = 6;
    let harness = Harness::start(service).await;
    let provisioner = Arc::new(FakeProvisioner {
        state: Arc::clone(&state),
        fail_init: true,
        wait_for_reconnect: false,
    });
    let (daemon, shutdown) = harness.spawn_daemon(provisioner);

    wait_for(|| !state.failed.lock().expect("failed jobs lock").is_empty()).await;
    assert_eq!(state.fail_calls.load(Ordering::SeqCst), 7);
    assert_eq!(state.sessions.load(Ordering::SeqCst), 1);
    assert!(
        state
            .completed
            .lock()
            .expect("completed jobs lock")
            .is_empty()
    );
    harness.stop(daemon, shutdown).await;
}

#[tokio::test]
async fn required_variables_do_not_trigger_a_second_terminal_rpc() {
    let state = Arc::new(State::default());
    let mut service = TestService::new(Arc::clone(&state), job("job-1"));
    service.required_variables_for = Some("job-1".into());
    let harness = Harness::start(service).await;
    let (daemon, shutdown) = harness.spawn_daemon(fake(&state));

    wait_for(|| state.update_calls.load(Ordering::SeqCst) >= 1).await;
    state.send_on_first_acquire(job("job-2")).await;
    wait_for(|| {
        state
            .completed
            .lock()
            .expect("completed jobs lock")
            .iter()
            .any(|job| job.job_id == "job-2")
    })
    .await;
    {
        let completed = state.completed.lock().expect("completed jobs lock");
        assert_eq!(completed.len(), 1);
        assert_eq!(completed[0].job_id, "job-2");
    }
    assert!(state.failed.lock().expect("failed jobs lock").is_empty());
    assert_eq!(state.complete_calls.load(Ordering::SeqCst), 1);
    assert_eq!(state.fail_calls.load(Ordering::SeqCst), 0);
    assert_eq!(state.acquire_calls.load(Ordering::SeqCst), 1);
    harness.stop(daemon, shutdown).await;
}
