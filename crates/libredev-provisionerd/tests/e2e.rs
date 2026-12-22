#![allow(clippy::pedantic)]

//! End-to-end over a real tonic channel on an ephemeral port with an
//! in-memory store and scripted fake provisioners (spec 06 flows):
//! enqueue -> acquire -> UpdateJob logs (capped) -> CompleteJob terminal
//! state; cancel propagation; double complete; handshake rejection;
//! key revocation; undelivered-claim failure; file chunking.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use chrono::TimeDelta;
use futures::StreamExt;
use libredev_proto::provisioner::v1 as pb;
use libredev_proto::provisioner::v1::provisioner_daemon_client::ProvisionerDaemonClient;
use libredev_provisionerd::auth::{RawToken, StaticAuth, TokenFlavor};
use libredev_provisionerd::session::{LogSink, Provisioner, ProvisionerResult, ProvisionerSession};
use libredev_provisionerd::store::{
    DbStore, InMemoryStore, Initiator, JobKind, JobStatus, JobView, NewJob,
};
use libredev_provisionerd::{DaemonConfig, InMemoryStore as Store, ServiceConfig, serve_ephemeral};
use prost::Message as _;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio_stream::wrappers::ReceiverStream;
use tokio_util::sync::CancellationToken;
use tonic::metadata::MetadataMap;
use tonic::transport::Channel;

const TOKEN: &str = "ldv_pr_0196e2c0abcd_q6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6s";
const PSK_KEY_ID: &str = "psk:0196e2c0abcd";

struct Harness {
    store: Arc<Store>,
    addr: SocketAddr,
    _server: JoinHandle<()>,
    shutdown: CancellationToken,
}

impl Harness {
    async fn start() -> Self {
        Self::with_config(ServiceConfig {
            heartbeat_interval: Duration::from_millis(100),
            stale_after: TimeDelta::seconds(60),
            backup_poll: Duration::from_millis(100),
            lease_ttl: TimeDelta::seconds(90),
            reaper_interval: Duration::from_millis(200),
            default_organization: Some("org-1".into()),
        })
        .await
    }

    async fn with_config(cfg: ServiceConfig) -> Self {
        let store = Arc::new(InMemoryStore::new());
        let auth = Arc::new(StaticAuth(vec![(
            RawToken::parse(TOKEN).expect("token"),
            TokenFlavor::PreShared,
        )]));
        let shutdown = CancellationToken::new();
        let sd = shutdown.clone();
        let (addr, server) =
            serve_ephemeral(
                store.clone(),
                auth,
                cfg,
                async move { sd.cancelled().await },
            )
            .await
            .expect("bind");
        Self {
            store,
            addr,
            _server: server,
            shutdown,
        }
    }

    fn daemon_config(&self) -> DaemonConfig {
        let mut cfg = DaemonConfig::new(format!("http://{}", self.addr), TOKEN, "daemond");
        cfg.organization = Some("org-1".into());
        cfg.update_interval = Duration::from_millis(200);
        cfg.log_flush_interval = Duration::from_millis(50);
        cfg.force_cancel_interval = Duration::from_secs(30);
        cfg
    }

    fn spawn_daemon(&self, prov: Arc<dyn Provisioner>) -> (JoinHandle<()>, CancellationToken) {
        let token = CancellationToken::new();
        let cfg = self.daemon_config();
        let t = token.clone();
        let handle = tokio::spawn(async move {
            libredev_provisionerd::run_daemon(cfg, prov, t)
                .await
                .expect("daemon run");
        });
        (handle, token)
    }

    async fn wait_status(&self, job_id: &str, want: JobStatus) -> JobView {
        for _ in 0..250 {
            if let Ok(j) = self.store.job(job_id).await
                && j.status == want
            {
                return j;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!(
            "job {job_id} never reached {want:?}; last: {:?}",
            self.store.job(job_id).await.map(|j| j.status)
        );
    }

    async fn import_job(&self) -> String {
        let payload = pb::TemplateImportJob {
            metadata: Some(pb::Metadata {
                template_id: "tpl-1".into(),
                template_version_id: "tv-1".into(),
                ..Default::default()
            }),
            user_variable_values: Vec::new(),
        }
        .encode_to_vec();
        self.store
            .enqueue_job(NewJob {
                organization_id: "org-1".into(),
                kind: JobKind::TemplateImport,
                initiator: Initiator::Human,
                initiator_id: "user-1".into(),
                provisioner: "terraform".into(),
                tags: Default::default(),
                user_name: "alice".into(),
                template_source_archive: b"fake-tar".to_vec(),
                payload,
            })
            .await
            .expect("enqueue")
    }

    async fn build_job(&self) -> String {
        let payload = pb::WorkspaceBuildJob {
            workspace_build_id: "b-1".into(),
            workspace_name: "dev".into(),
            transition: pb::WorkspaceTransition::Start as i32,
            metadata: Some(pb::Metadata::default()),
            ..Default::default()
        }
        .encode_to_vec();
        self.store
            .enqueue_job(NewJob {
                organization_id: "org-1".into(),
                kind: JobKind::WorkspaceBuild,
                initiator: Initiator::Automation,
                initiator_id: "user-1".into(),
                provisioner: "terraform".into(),
                tags: Default::default(),
                user_name: "automation".into(),
                template_source_archive: Vec::new(),
                payload,
            })
            .await
            .expect("enqueue")
    }

    async fn raw_client(&self) -> ProvisionerDaemonClient<Channel> {
        ProvisionerDaemonClient::connect(format!("http://{}", self.addr))
            .await
            .expect("connect")
    }
}

fn attach(md: &mut MetadataMap) {
    use tonic::metadata::MetadataValue;
    for (k, v) in [
        ("authorization", format!("Bearer {TOKEN}")),
        ("x-libredev-daemon-name", "rawd".into()),
        ("x-libredev-organization", "org-1".into()),
        ("x-libredev-provisioners", "terraform".into()),
        ("x-libredev-proto-major", "1".into()),
        ("x-libredev-proto-minor", "0".into()),
    ] {
        md.insert(
            tonic::metadata::MetadataKey::from_bytes(k.as_bytes()).expect("key"),
            MetadataValue::try_from(v).expect("value"),
        );
    }
}

struct Echo {
    big_logs: bool,
}

impl Echo {
    fn new() -> Self {
        Self { big_logs: false }
    }
}

#[async_trait]
impl Provisioner for Echo {
    async fn session(&self, _cfg: pb::Config) -> Box<dyn ProvisionerSession> {
        Box::new(EchoSession {
            big_logs: self.big_logs,
        })
    }
}

struct EchoSession {
    big_logs: bool,
}

#[async_trait]
impl ProvisionerSession for EchoSession {
    async fn init(
        &mut self,
        req: pb::InitRequest,
        log: LogSink,
        _cancel: CancellationToken,
    ) -> ProvisionerResult<pb::InitComplete> {
        if !req.template_source_archive.is_empty() {
            assert_eq!(req.template_source_archive, b"fake-tar");
        }
        let _ = log
            .send(pb::Log {
                source: pb::LogSource::Provisioner as i32,
                level: pb::LogLevel::Info as i32,
                created_at_ms: 0,
                stage: "Setting up".into(),
                output: "inited".into(),
            })
            .await;
        Ok(pb::InitComplete::default())
    }

    async fn parse(
        &mut self,
        _req: pb::ParseRequest,
        _log: LogSink,
        _cancel: CancellationToken,
    ) -> ProvisionerResult<pb::ParseComplete> {
        Ok(pb::ParseComplete {
            template_variables: vec![pb::TemplateVariable {
                name: "region".into(),
                r#type: "string".into(),
                required: true,
                ..Default::default()
            }],
            readme: b"README".to_vec(),
            workspace_tags: std::collections::HashMap::from([(
                "scope".to_string(),
                "organization".to_string(),
            )]),
            ..Default::default()
        })
    }

    async fn plan(
        &mut self,
        _req: pb::PlanRequest,
        _log: LogSink,
        _cancel: CancellationToken,
    ) -> ProvisionerResult<pb::PlanComplete> {
        Ok(pb::PlanComplete::default())
    }

    async fn apply(
        &mut self,
        _req: pb::ApplyRequest,
        log: LogSink,
        _cancel: CancellationToken,
    ) -> ProvisionerResult<pb::ApplyComplete> {
        if self.big_logs {
            for _ in 0..3 {
                let _ = log
                    .send(pb::Log {
                        stage: "Starting workspace".into(),
                        output: "x".repeat(512 * 1024),
                        ..Default::default()
                    })
                    .await;
            }
        }
        Ok(pb::ApplyComplete {
            state: b"tfstate".to_vec(),
            ..Default::default()
        })
    }

    async fn graph(
        &mut self,
        _req: pb::GraphRequest,
        _log: LogSink,
        _cancel: CancellationToken,
    ) -> ProvisionerResult<pb::GraphComplete> {
        Ok(pb::GraphComplete {
            resources: vec![pb::Resource {
                id: "r-1".into(),
                name: "libredev_workspace.dev".into(),
                r#type: "libredev_workspace".into(),
                ..Default::default()
            }],
            ..Default::default()
        })
    }
}

/// Waits for the provisioner session to observe a cancel, then completes.
struct CancelWatcher {
    observed: Arc<AtomicBool>,
}

#[async_trait]
impl Provisioner for CancelWatcher {
    async fn session(&self, _cfg: pb::Config) -> Box<dyn ProvisionerSession> {
        Box::new(WatcherSession {
            observed: Arc::clone(&self.observed),
        })
    }
}

struct WatcherSession {
    observed: Arc<AtomicBool>,
}

#[async_trait]
impl ProvisionerSession for WatcherSession {
    async fn init(
        &mut self,
        _req: pb::InitRequest,
        _log: LogSink,
        _cancel: CancellationToken,
    ) -> ProvisionerResult<pb::InitComplete> {
        Ok(pb::InitComplete::default())
    }
    async fn parse(
        &mut self,
        _req: pb::ParseRequest,
        _log: LogSink,
        _cancel: CancellationToken,
    ) -> ProvisionerResult<pb::ParseComplete> {
        Ok(pb::ParseComplete::default())
    }
    async fn plan(
        &mut self,
        _req: pb::PlanRequest,
        _log: LogSink,
        _cancel: CancellationToken,
    ) -> ProvisionerResult<pb::PlanComplete> {
        Ok(pb::PlanComplete::default())
    }
    async fn apply(
        &mut self,
        _req: pb::ApplyRequest,
        _log: LogSink,
        cancel: CancellationToken,
    ) -> ProvisionerResult<pb::ApplyComplete> {
        // Cooperative cancel: waits (bounded) and still returns complete.
        let _ = tokio::time::timeout(Duration::from_secs(20), cancel.cancelled()).await;
        self.observed.store(true, Ordering::SeqCst);
        Ok(pb::ApplyComplete {
            state: b"partial".to_vec(),
            ..Default::default()
        })
    }
    async fn graph(
        &mut self,
        _req: pb::GraphRequest,
        _log: LogSink,
        _cancel: CancellationToken,
    ) -> ProvisionerResult<pb::GraphComplete> {
        Ok(pb::GraphComplete::default())
    }
}

async fn wait_running(h: &Harness, job_id: &str) {
    for _ in 0..250 {
        if let Ok(j) = h.store.job(job_id).await
            && j.status == JobStatus::Running
        {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("job {job_id} never started");
}

#[tokio::test]
async fn golden_enqueue_acquire_update_complete() {
    let h = Harness::start().await;
    let (dh, dtoken) = h.spawn_daemon(Arc::new(Echo::new()));

    let job_id = h.import_job().await;
    let job = h.wait_status(&job_id, JobStatus::Succeeded).await;
    assert!(job.logs.iter().any(|l| l.stage == "Setting up"));
    assert!(
        job.logs
            .iter()
            .any(|l| l.stage == "Parsing template parameters"),
        "stages seen: {:?}",
        job.logs
            .iter()
            .map(|l| (&l.stage, &l.output))
            .collect::<Vec<_>>()
    );
    assert!(
        job.logs
            .iter()
            .any(|l| l.source == pb::LogSource::Provisioner as i32 && l.output == "inited"),
        "provisioner logs are ingested"
    );
    assert_eq!(job.template_variables.len(), 1);
    assert_eq!(job.template_variables[0].name, "region");
    assert_eq!(job.readme, b"README");
    assert!(!job.logs_overflowed);
    let done = pb::CompletedJob::decode(job.terminal_payload.as_slice()).expect("terminal");
    assert!(matches!(
        done.r#type,
        Some(pb::completed_job::Type::TemplateImport(_))
    ));

    // The acquire stream is long-lived: a second job runs on the same daemon.
    let job2 = h.import_job().await;
    h.wait_status(&job2, JobStatus::Succeeded).await;

    dtoken.cancel();
    tokio::time::timeout(Duration::from_secs(5), dh)
        .await
        .expect("daemon exits")
        .expect("no panic");
    h.shutdown.cancel();
}

#[tokio::test]
async fn log_overflow_marks_job_and_keeps_one_terminal_line() {
    let h = Harness::start().await;
    let (dh, dtoken) = h.spawn_daemon(Arc::new(Echo { big_logs: true }));
    let job_id = h.build_job().await;
    let job = h.wait_status(&job_id, JobStatus::Succeeded).await;
    assert!(job.logs_overflowed);
    assert!(job.log_bytes <= libredev_provisionerd::store::LOG_CAP_BYTES);
    let warns: Vec<_> = job
        .logs
        .iter()
        .filter(|l| l.level == pb::LogLevel::Warn as i32)
        .collect();
    assert_eq!(warns.len(), 1, "exactly one terminal overflow line");
    assert_eq!(
        warns[0].output,
        libredev_provisionerd::store::LOG_OVERFLOW_LINE
    );
    dtoken.cancel();
    let _ = dh.await;
    h.shutdown.cancel();
}

#[tokio::test]
async fn cancel_pushes_signal_and_terminalizes_canceled() {
    let h = Harness::start().await;
    let observed = Arc::new(AtomicBool::new(false));
    let (dh, dtoken) = h.spawn_daemon(Arc::new(CancelWatcher {
        observed: Arc::clone(&observed),
    }));
    let job_id = h.build_job().await;
    wait_running(&h, &job_id).await;
    h.store.cancel_job(&job_id).await.expect("cancel");
    let job = h.wait_status(&job_id, JobStatus::Canceled).await;
    assert!(
        observed.load(Ordering::SeqCst),
        "JobSignal{{canceled}} must reach the provisioner session"
    );
    // Partial state survives via the normal completion of the canceled build.
    assert!(!job.terminal_payload.is_empty());
    dtoken.cancel();
    let _ = dh.await;
    h.shutdown.cancel();
}

#[tokio::test]
async fn double_complete_is_failed_precondition() {
    let h = Harness::start().await;
    let mut client = h.raw_client().await;
    let (ctl_tx, ctl_rx) = mpsc::channel(1);
    let mut req = tonic::Request::new(ReceiverStream::new(ctl_rx));
    attach(req.metadata_mut());
    let mut jobs = client
        .acquire_jobs(req)
        .await
        .expect("acquire")
        .into_inner();
    let job_id = h.import_job().await;
    let job = tokio::time::timeout(Duration::from_secs(5), jobs.next())
        .await
        .expect("job within timeout")
        .expect("stream ok")
        .expect("no rpc error");
    assert_eq!(job.job_id, job_id);

    // Open the update stream as the lease owner (first update buffered).
    let (upd_tx, upd_rx) = mpsc::channel(8);
    let mut ureq = tonic::Request::new(ReceiverStream::new(upd_rx));
    attach(ureq.metadata_mut());
    upd_tx
        .send(pb::JobUpdate {
            job_id: job_id.clone(),
            ..Default::default()
        })
        .await
        .unwrap();
    let mut signals = client.update_job(ureq).await.expect("update").into_inner();
    let sig = signals
        .message()
        .await
        .expect("signal")
        .expect("initial signal");
    assert!(!sig.canceled);

    let done = pb::CompletedJob {
        job_id: job_id.clone(),
        r#type: None,
    };
    let mut c1 = tonic::Request::new(done.clone());
    attach(c1.metadata_mut());
    client.complete_job(c1).await.expect("first complete");

    let mut c2 = tonic::Request::new(done);
    attach(c2.metadata_mut());
    let err = client.complete_job(c2).await.expect_err("double complete");
    assert_eq!(err.code(), tonic::Code::FailedPrecondition);
    assert!(err.message().contains("job already completed"));

    // A different daemon identity may not terminalize the job either.
    drop(ctl_tx);
    drop(upd_tx);
    h.shutdown.cancel();
}

#[tokio::test]
async fn non_owner_update_is_permission_denied() {
    let h = Harness::start().await;
    let mut client = h.raw_client().await;
    let (ctl_tx, ctl_rx) = mpsc::channel(1);
    let mut req = tonic::Request::new(ReceiverStream::new(ctl_rx));
    attach(req.metadata_mut());
    let mut jobs = client
        .acquire_jobs(req)
        .await
        .expect("acquire")
        .into_inner();
    let job_id = h.import_job().await;
    tokio::time::timeout(Duration::from_secs(5), jobs.next())
        .await
        .expect("claim")
        .expect("stream")
        .expect("job");
    // Same (org, name) upserts to the same daemon row, so use a second
    // client whose declared name differs.
    let (upd_tx, upd_rx) = mpsc::channel(4);
    let mut ureq = tonic::Request::new(ReceiverStream::new(upd_rx));
    attach(ureq.metadata_mut());
    ureq.metadata_mut().insert(
        tonic::metadata::MetadataKey::from_bytes(b"x-libredev-daemon-name").unwrap(),
        "impostor".parse().unwrap(),
    );
    upd_tx
        .send(pb::JobUpdate {
            job_id: job_id.clone(),
            ..Default::default()
        })
        .await
        .unwrap();
    let res = client.update_job(ureq).await;
    // First update carries the other daemon's job id -> NotOwner surfaces
    // as the stream error (handler processed it before responding).
    let mut stream = match res {
        Ok(r) => r.into_inner(),
        Err(e) => {
            assert_eq!(e.code(), tonic::Code::PermissionDenied);
            drop(ctl_tx);
            drop(upd_tx);
            h.shutdown.cancel();
            return;
        }
    };
    upd_tx
        .send(pb::JobUpdate {
            job_id,
            ..Default::default()
        })
        .await
        .unwrap();
    let err = stream
        .message()
        .await
        .expect_err("not-owner surfaces as status");
    assert_eq!(err.code(), tonic::Code::PermissionDenied);
    drop(ctl_tx);
    drop(upd_tx);
    h.shutdown.cancel();
}

#[tokio::test]
async fn unsupported_proto_major_is_failed_precondition() {
    let h = Harness::start().await;
    let mut client = h.raw_client().await;
    let (_ctl_tx, ctl_rx) = mpsc::channel(1);
    let mut req = tonic::Request::new(ReceiverStream::new(ctl_rx));
    attach(req.metadata_mut());
    req.metadata_mut().insert(
        tonic::metadata::MetadataKey::from_bytes(b"x-libredev-proto-major").unwrap(),
        "2".parse().unwrap(),
    );
    let err = client.acquire_jobs(req).await.expect_err("rejected");
    assert_eq!(err.code(), tonic::Code::FailedPrecondition);
    h.shutdown.cancel();
}

#[tokio::test]
async fn key_deletion_terminates_live_session() {
    let h = Harness::start().await;
    let mut client = h.raw_client().await;
    let (_ctl_tx, ctl_rx) = mpsc::channel(1);
    let mut req = tonic::Request::new(ReceiverStream::new(ctl_rx));
    attach(req.metadata_mut());
    let mut jobs = client
        .acquire_jobs(req)
        .await
        .expect("acquire established")
        .into_inner();
    // Heartbeat tick is 100ms in tests; revoke the PSK key.
    h.store.set_key(PSK_KEY_ID, false);
    let end = tokio::time::timeout(Duration::from_secs(5), jobs.next())
        .await
        .expect("stream ends promptly");
    assert!(
        end.is_none() || end.expect("status").is_err(),
        "stream must close"
    );
    h.shutdown.cancel();
}

#[tokio::test]
async fn key_deletion_drains_active_job_and_rejects_new_work() {
    let h = Harness::start().await;
    let mut client = h.raw_client().await;
    let (ctl_tx, ctl_rx) = mpsc::channel(1);
    let mut req = tonic::Request::new(ReceiverStream::new(ctl_rx));
    attach(req.metadata_mut());
    let mut jobs = client
        .acquire_jobs(req)
        .await
        .expect("acquire established")
        .into_inner();
    let active_id = h.import_job().await;
    let active = tokio::time::timeout(Duration::from_secs(5), jobs.next())
        .await
        .expect("active job delivery")
        .expect("stream")
        .expect("job");
    assert_eq!(active.job_id, active_id);

    let (upd_tx, upd_rx) = mpsc::channel(8);
    let mut ureq = tonic::Request::new(ReceiverStream::new(upd_rx));
    attach(ureq.metadata_mut());
    upd_tx
        .send(pb::JobUpdate {
            job_id: active_id.clone(),
            ..Default::default()
        })
        .await
        .unwrap();
    let mut signals = client.update_job(ureq).await.expect("update").into_inner();
    signals
        .message()
        .await
        .expect("initial signal")
        .expect("signal present");

    h.store.set_key(PSK_KEY_ID, false);

    let (_new_ctl_tx, new_ctl_rx) = mpsc::channel(1);
    let mut new_req = tonic::Request::new(ReceiverStream::new(new_ctl_rx));
    attach(new_req.metadata_mut());
    let error = client
        .acquire_jobs(new_req)
        .await
        .expect_err("revoked key cannot open another acquire session");
    assert_eq!(error.code(), tonic::Code::PermissionDenied);

    upd_tx
        .send(pb::JobUpdate {
            job_id: active_id.clone(),
            logs: vec![pb::Log {
                stage: "apply".into(),
                output: "still running".into(),
                ..Default::default()
            }],
            ..Default::default()
        })
        .await
        .unwrap();
    let signal = tokio::time::timeout(Duration::from_secs(5), signals.message())
        .await
        .expect("active update remains connected")
        .expect("active update status")
        .expect("active update signal");
    assert!(!signal.canceled);

    let queued_id = h.import_job().await;
    let early = tokio::time::timeout(Duration::from_millis(300), jobs.next()).await;
    assert!(
        early.is_err(),
        "revoked session must neither close active work nor deliver new work: {early:?}"
    );
    assert_eq!(
        h.store.job(&queued_id).await.expect("queued job").status,
        JobStatus::Queued
    );

    client
        .complete_job({
            let mut request = tonic::Request::new(pb::CompletedJob {
                job_id: active_id.clone(),
                r#type: None,
            });
            attach(request.metadata_mut());
            request
        })
        .await
        .expect("claimed job can finish after revocation");
    h.wait_status(&active_id, JobStatus::Succeeded).await;
    let end = tokio::time::timeout(Duration::from_secs(5), jobs.next())
        .await
        .expect("drained session closes");
    assert!(end.is_none() || end.expect("stream status").is_err());
    assert_eq!(
        h.store.job(&queued_id).await.expect("queued job").status,
        JobStatus::Queued,
        "deferred revocation must not requeue or claim new work"
    );

    drop(upd_tx);
    drop(ctl_tx);
    h.shutdown.cancel();
}

#[tokio::test]
async fn required_variables_fail_the_job_over_the_transport() {
    let h = Harness::start().await;
    let mut client = h.raw_client().await;
    let (ctl_tx, ctl_rx) = mpsc::channel(1);
    let mut req = tonic::Request::new(ReceiverStream::new(ctl_rx));
    attach(req.metadata_mut());
    let mut jobs = client
        .acquire_jobs(req)
        .await
        .expect("acquire")
        .into_inner();
    let job_id = h.import_job().await;
    tokio::time::timeout(Duration::from_secs(5), jobs.next())
        .await
        .expect("claim")
        .expect("stream")
        .expect("job");
    h.store.set_resolved_values(&job_id, Vec::new());

    let (upd_tx, upd_rx) = mpsc::channel(1);
    let mut ureq = tonic::Request::new(ReceiverStream::new(upd_rx));
    attach(ureq.metadata_mut());
    upd_tx
        .send(pb::JobUpdate {
            job_id: job_id.clone(),
            template_variables: vec![pb::TemplateVariable {
                name: "region".into(),
                required: true,
                ..Default::default()
            }],
            ..Default::default()
        })
        .await
        .unwrap();
    let error = client
        .update_job(ureq)
        .await
        .expect_err("missing required value rejects the update");
    assert_eq!(error.code(), tonic::Code::FailedPrecondition);
    assert!(
        error
            .message()
            .contains(libredev_provisionerd::error_codes::REQUIRED_TEMPLATE_VARIABLES)
    );
    let job = h.wait_status(&job_id, JobStatus::Failed).await;
    assert_eq!(
        job.terminal_error_code.as_deref(),
        Some(libredev_provisionerd::error_codes::REQUIRED_TEMPLATE_VARIABLES)
    );

    drop(upd_tx);
    drop(ctl_tx);
    h.shutdown.cancel();
}

#[tokio::test]
async fn dropped_acquire_stream_fails_claimed_undelivered_job() {
    let h = Harness::start().await;
    let mut client = h.raw_client().await;
    let (ctl_tx, ctl_rx) = mpsc::channel(1);
    let mut req = tonic::Request::new(ReceiverStream::new(ctl_rx));
    attach(req.metadata_mut());
    let mut jobs = client
        .acquire_jobs(req)
        .await
        .expect("acquire")
        .into_inner();
    let job_id = h.import_job().await;
    tokio::time::timeout(Duration::from_secs(5), jobs.next())
        .await
        .expect("job delivered")
        .expect("stream")
        .expect("job");
    // Kill the connection without ever opening UpdateJob.
    drop(jobs);
    drop(ctl_tx);
    drop(client);
    let job = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let j = h.store.job(&job_id).await.unwrap();
            if j.status == JobStatus::Failed {
                return j;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("job terminalized after stream loss");
    assert!(
        job.terminal_error
            .as_deref()
            .is_some_and(|e| e.contains("connection to provisioner daemon")),
        "claimed-but-undelivered fails with the broken-connection rule: {job:?}",
    );
    h.shutdown.cancel();
}

#[tokio::test]
async fn upload_and_download_file_chunks_roundtrip() {
    let h = Harness::start().await;
    let mut client = h.raw_client().await;
    let payload: Vec<u8> = (0..(1024 * 1024 + 7)).map(|i| (i % 251) as u8).collect();
    use sha2::{Digest as _, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(&payload);
    let expected_sha = hasher.finalize().to_vec();

    let (tx, rx) = mpsc::channel(8);
    let kind = pb::FileKind::ModuleArchive as i32;
    let chunks = 2i32;
    tx.send(pb::FileChunk {
        chunk: Some(pb::file_chunk::Chunk::Header(pb::FileHeader {
            kind,
            size: payload.len() as i64,
            chunks,
        })),
    })
    .await
    .unwrap();
    let half = payload.len().div_ceil(2);
    let (a, b) = payload.split_at(half);
    tx.send(pb::FileChunk {
        chunk: Some(pb::file_chunk::Chunk::Piece(pb::ChunkPiece {
            data: a.to_vec(),
            piece_index: 0,
        })),
    })
    .await
    .unwrap();
    tx.send(pb::FileChunk {
        chunk: Some(pb::file_chunk::Chunk::Piece(pb::ChunkPiece {
            data: b.to_vec(),
            piece_index: 1,
        })),
    })
    .await
    .unwrap();
    drop(tx);
    let mut ureq = tonic::Request::new(ReceiverStream::new(rx));
    attach(ureq.metadata_mut());
    let rf = client.upload_file(ureq).await.expect("upload").into_inner();
    assert_eq!(rf.sha256, expected_sha);
    assert_eq!(rf.kind, kind);

    let mut dreq = tonic::Request::new(rf.clone());
    attach(dreq.metadata_mut());
    let mut stream = client
        .download_file(dreq)
        .await
        .expect("download")
        .into_inner();
    let mut got: Vec<u8> = Vec::new();
    let mut header_seen = false;
    while let Some(chunk) = stream.message().await.expect("chunk") {
        match chunk.chunk {
            Some(pb::file_chunk::Chunk::Header(h)) => {
                assert_eq!(h.size, payload.len() as i64);
                header_seen = true;
            }
            Some(pb::file_chunk::Chunk::Piece(p)) => got.extend_from_slice(&p.data),
            _ => panic!("unexpected chunk"),
        }
    }
    assert!(header_seen);
    assert_eq!(got, payload);

    let mut miss = tonic::Request::new(pb::FileRef {
        sha256: vec![9; 32],
        kind,
    });
    attach(miss.metadata_mut());
    let err = client.download_file(miss).await.expect_err("missing file");
    assert_eq!(err.code(), tonic::Code::NotFound);
    h.shutdown.cancel();
}

#[tokio::test]
async fn malformed_and_empty_file_uploads_are_rejected() {
    let h = Harness::start().await;
    let mut client = h.raw_client().await;
    let kind = pb::FileKind::ModuleArchive as i32;
    let header = |size, chunks| pb::FileChunk {
        chunk: Some(pb::file_chunk::Chunk::Header(pb::FileHeader {
            kind,
            size,
            chunks,
        })),
    };
    let piece = |piece_index, data: &[u8]| pb::FileChunk {
        chunk: Some(pb::file_chunk::Chunk::Piece(pb::ChunkPiece {
            data: data.to_vec(),
            piece_index,
        })),
    };
    let cases = vec![
        (Vec::new(), tonic::Code::InvalidArgument),
        (
            vec![header(2, 2), piece(1, b"a"), piece(0, b"b")],
            tonic::Code::InvalidArgument,
        ),
        (
            vec![header(2, 1), piece(0, b"a")],
            tonic::Code::InvalidArgument,
        ),
        (
            vec![header(1, 2), piece(0, b"a")],
            tonic::Code::InvalidArgument,
        ),
        (
            vec![header(1, 2), piece(0, b""), piece(1, b"a")],
            tonic::Code::OutOfRange,
        ),
    ];

    for (chunks, expected) in cases {
        let (tx, rx) = mpsc::channel(8);
        for chunk in chunks {
            tx.send(chunk).await.unwrap();
        }
        drop(tx);
        let mut request = tonic::Request::new(ReceiverStream::new(rx));
        attach(request.metadata_mut());
        let error = client
            .upload_file(request)
            .await
            .expect_err("malformed upload must be rejected");
        assert_eq!(error.code(), expected, "{error}");
    }
    h.shutdown.cancel();
}

#[tokio::test]
async fn psk_registration_is_visible_on_the_daemon_row() {
    let h = Harness::start().await;
    let (dh, dtoken) = h.spawn_daemon(Arc::new(Echo::new()));
    let job_id = h.import_job().await;
    h.wait_status(&job_id, JobStatus::Succeeded).await;
    // The handshake upserted a daemon row keyed by (org, name).
    let probe = h
        .store
        .register_daemon(&libredev_provisionerd::store::DaemonRegistration {
            organization_id: "org-1".into(),
            key_id: PSK_KEY_ID.into(),
            name: "daemond".into(),
            provisioners: vec!["terraform".into()],
            tags: Default::default(),
            api_version: "1.0".into(),
            build_version: "test".into(),
        })
        .await
        .expect("register");
    assert_eq!(probe.name, "daemond");
    assert!(matches!(
        probe.status,
        libredev_provisionerd::store::DaemonStatus::Idle
            | libredev_provisionerd::store::DaemonStatus::Busy
    ));
    dtoken.cancel();
    let _ = dh.await;
    h.shutdown.cancel();
}

#[tokio::test]
async fn repro_update_stream_after_first_signal() {
    let h = Harness::start().await;
    let job_id = h.import_job().await;
    let mut client = h.raw_client().await;
    let (ctl_tx, ctl_rx) = mpsc::channel(1);
    let mut req = tonic::Request::new(ReceiverStream::new(ctl_rx));
    attach(req.metadata_mut());
    let mut jobs = client
        .acquire_jobs(req)
        .await
        .expect("acquire")
        .into_inner();
    let _ctl = ctl_tx;
    let acquired = tokio::time::timeout(Duration::from_secs(5), jobs.next())
        .await
        .expect("job")
        .expect("stream ok")
        .expect("decode");
    assert_eq!(acquired.job_id, job_id);

    let (tx, rx) = mpsc::channel::<pb::JobUpdate>(64);
    tx.send(pb::JobUpdate {
        job_id: job_id.clone(),
        logs: vec![pb::Log {
            stage: "one".into(),
            output: "1".into(),
            ..Default::default()
        }],
        ..Default::default()
    })
    .await
    .unwrap();
    let mut upd_req = tonic::Request::new(ReceiverStream::new(rx));
    attach(upd_req.metadata_mut());
    let mut signals = client
        .update_job(upd_req)
        .await
        .expect("update_job open")
        .into_inner();
    let sig = signals.message().await.expect("sig").expect("first signal");
    assert!(!sig.canceled);

    tx.send(pb::JobUpdate {
        job_id: job_id.clone(),
        logs: vec![pb::Log {
            stage: "two".into(),
            output: "2".into(),
            ..Default::default()
        }],
        ..Default::default()
    })
    .await
    .unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    let job = h.store.job(&job_id).await.expect("job");
    let stages: Vec<_> = job.logs.iter().map(|l| l.stage.clone()).collect();
    assert!(stages.contains(&"two".to_string()), "stages: {stages:?}");
    drop(tx);
    h.shutdown.cancel();
}

/// Commits state from apply and then reports the apply as failed, the shape
/// a real terraform apply produces when it stops partway (an
/// `ApplyComplete` carrying both `state` and `error`).
struct PartialApplyFailure;

#[async_trait]
impl Provisioner for PartialApplyFailure {
    async fn session(&self, _cfg: pb::Config) -> Box<dyn ProvisionerSession> {
        Box::new(Self)
    }
}

#[async_trait]
impl ProvisionerSession for PartialApplyFailure {
    async fn init(
        &mut self,
        _req: pb::InitRequest,
        _log: LogSink,
        _cancel: CancellationToken,
    ) -> ProvisionerResult<pb::InitComplete> {
        Ok(pb::InitComplete::default())
    }
    async fn parse(
        &mut self,
        _req: pb::ParseRequest,
        _log: LogSink,
        _cancel: CancellationToken,
    ) -> ProvisionerResult<pb::ParseComplete> {
        Ok(pb::ParseComplete::default())
    }
    async fn plan(
        &mut self,
        _req: pb::PlanRequest,
        _log: LogSink,
        _cancel: CancellationToken,
    ) -> ProvisionerResult<pb::PlanComplete> {
        Ok(pb::PlanComplete::default())
    }
    async fn apply(
        &mut self,
        _req: pb::ApplyRequest,
        _log: LogSink,
        _cancel: CancellationToken,
    ) -> ProvisionerResult<pb::ApplyComplete> {
        Ok(pb::ApplyComplete {
            state: b"partial-tfstate".to_vec(),
            error: "apply exploded".into(),
            ..Default::default()
        })
    }
    async fn graph(
        &mut self,
        _req: pb::GraphRequest,
        _log: LogSink,
        _cancel: CancellationToken,
    ) -> ProvisionerResult<pb::GraphComplete> {
        unreachable!("a failed apply must not reach the graph step")
    }
}

#[tokio::test]
async fn failed_apply_keeps_partial_state_in_the_terminal_payload() {
    let h = Harness::start().await;
    let (dh, dtoken) = h.spawn_daemon(Arc::new(PartialApplyFailure));
    let job_id = h.build_job().await;
    let job = h.wait_status(&job_id, JobStatus::Failed).await;
    assert!(
        job.terminal_error
            .as_deref()
            .is_some_and(|error| error.contains("apply exploded"))
    );
    let failed =
        pb::FailedJob::decode(job.terminal_payload.as_slice()).expect("FailedJob terminal payload");
    assert_eq!(failed.error, "apply exploded");
    match failed
        .r#type
        .expect("committed state survives a failed apply")
    {
        pb::failed_job::Type::WorkspaceBuild(build) => {
            assert_eq!(build.state, b"partial-tfstate");
        }
    }
    dtoken.cancel();
    let _ = dh.await;
    h.shutdown.cancel();
}
