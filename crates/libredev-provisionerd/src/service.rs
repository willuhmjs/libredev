//! Server-side `ProvisionerDaemon` gRPC service (spec 06).
//!
//! One logical per-daemon-connection context is built from gRPC metadata
//! on every RPC (identity is never taken in-band). Job state lives behind
//! [`DbStore`]; the [`Acquirer`] performs domain claims and pushes jobs
//! down each daemon's `AcquireJobs` stream.

use std::collections::HashMap;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use chrono::TimeDelta;
use futures::stream::{Stream, StreamExt};
use libredev_proto::provisioner::v1 as pb;
use libredev_proto::provisioner::v1::provisioner_daemon_server::{
    ProvisionerDaemon, ProvisionerDaemonServer,
};
use sha2::{Digest as _, Sha256};
use tokio::sync::{mpsc, watch};
use tokio_stream::wrappers::ReceiverStream;
use tokio_util::sync::CancellationToken;
use tonic::transport::Server;
use tonic::{Request, Response, Status, Streaming};
use tracing::{debug, info, warn};

use crate::acquirer::{AcquireGuard, Acquirer, DomainKey};
use crate::auth::{AuthProvider, Identity, TokenFlavor};
use crate::reaper::spawn_reaper;
use crate::store::{
    DEFAULT_LEASE_TTL, DEFAULT_STALE_INTERVAL, DaemonRegistration, DaemonRetention, DaemonStatus,
    DbStore, JobTimeouts, StoreError,
};
use crate::tags::Tags;
use crate::tls::ServerTlsConfig;

/// Upper bound on a single transferred file (module archives).
pub const MAX_FILE_BYTES: i64 = 64 * 1024 * 1024;
/// Chunk size for `DownloadFile` responses.
pub const FILE_CHUNK_BYTES: usize = 1024 * 1024;

/// Tunables mirroring spec 06 timing constants.
#[derive(Debug, Clone)]
pub struct ServiceConfig {
    /// Per-connection `last_seen_at` touch + key-revocation check period.
    pub heartbeat_interval: Duration,
    pub stale_after: TimeDelta,
    pub backup_poll: Duration,
    pub lease_ttl: TimeDelta,
    /// Maintenance reaper tick (daemon staleness, crash reaper, the
    /// hung/daemonless job timeout detector, and the offline daemon-row
    /// retention pass). The detector thresholds themselves live on
    /// [`DaemonService`] as [`JobTimeouts`] and the retention thresholds
    /// as [`DaemonRetention`] (`with_job_timeouts` /
    /// `with_daemon_retention`); wiring them to deployment config is a
    /// separate lane (see `reports/provisioner-job-timeout-reaper.md`).
    pub reaper_interval: Duration,
    /// Organization applied to PSK tokens that omit a declaration and to
    /// session-token daemons.
    pub default_organization: Option<String>,
}

impl Default for ServiceConfig {
    fn default() -> Self {
        Self {
            heartbeat_interval: Duration::from_secs(60),
            stale_after: DEFAULT_STALE_INTERVAL,
            backup_poll: crate::acquirer::DEFAULT_BACKUP_POLL,
            lease_ttl: DEFAULT_LEASE_TTL,
            reaper_interval: Duration::from_secs(15),
            default_organization: None,
        }
    }
}

type ServiceStream<T> = Pin<Box<dyn Stream<Item = Result<T, Status>> + Send + 'static>>;

fn store_status(e: StoreError) -> Status {
    match e {
        StoreError::NotFound(id) => Status::not_found(id),
        StoreError::NotOwner => Status::permission_denied("job is not owned by this daemon"),
        StoreError::AlreadyCompleted => Status::failed_precondition("job already completed"),
        StoreError::RequiredVariables(e) => Status::failed_precondition(format!(
            "{}: {e}",
            crate::store::error_codes::REQUIRED_TEMPLATE_VARIABLES
        )),
        StoreError::PermissionDenied(e) => Status::permission_denied(e),
        StoreError::Unavailable(e) => Status::unavailable(e),
        StoreError::Other(e) => Status::internal(e),
    }
}

/// Apply one `JobUpdate` to storage: schema side channel first, log
/// batches otherwise, empty updates as pure lease renewals.
async fn apply_update<S: DbStore>(
    store: &Arc<S>,
    job_id: &str,
    daemon_id: &str,
    update: &pb::JobUpdate,
) -> Result<crate::store::UpdateOutcome, Status> {
    let has_schema = !update.template_variables.is_empty()
        || !update.readme.is_empty()
        || !update.workspace_tags.is_empty();
    if has_schema {
        let tags: Tags = update
            .workspace_tags
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        store
            .update_schema(
                job_id,
                daemon_id,
                &update.template_variables,
                &update.readme,
                &tags,
            )
            .await
            .map_err(store_status)?;
    }
    if has_schema && update.logs.is_empty() {
        return store
            .append_logs(job_id, daemon_id, &[])
            .await
            .map_err(store_status);
    }
    store
        .append_logs(job_id, daemon_id, &update.logs)
        .await
        .map_err(store_status)
}

/// Runs `fail_orphans` when the acquire response stream is dropped
/// (client disconnect or graceful end).
struct MoveOnDrop<S: DbStore>(Arc<S>, DeliveryTracker, String);

impl<S: DbStore> Drop for MoveOnDrop<S> {
    fn drop(&mut self) {
        let tracker = std::mem::take(&mut self.1);
        tracker.clear_daemon(&self.2);
        tracker.fail_orphans(Arc::clone(&self.0), &self.2);
    }
}

/// Delegates to `inner`; fires the cleanup hook on drop.
struct OutboundStream<T> {
    inner: ServiceStream<T>,
    cleanup: Option<Box<dyn Send + 'static>>,
    /// When set, the stream ends with a status error once the token fires:
    /// a host drain interrupting an endless RPC is not a completed response.
    abort: Option<CancellationToken>,
}

impl<T> Stream for OutboundStream<T> {
    type Item = Result<T, Status>;
    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        if let Some(token) = &self.abort
            && std::pin::pin!(token.cancelled()).poll(cx).is_ready()
        {
            return Poll::Ready(Some(Err(Status::unavailable(
                "the server is shutting down",
            ))));
        }
        self.inner.as_mut().poll_next(cx)
    }
}

impl<T> Drop for OutboundStream<T> {
    fn drop(&mut self) {
        if let Some(cleanup) = self.cleanup.take() {
            drop(cleanup);
        }
    }
}

/// Jobs sent on an acquire stream but not yet picked up by an `UpdateJob`
/// stream. Starting an update removes the job from this set; disconnecting
/// the acquire stream then fails only that daemon's remaining deliveries.
#[derive(Clone)]
struct DeliveryTracker {
    pending: Arc<Mutex<HashMap<String, String>>>, // job_id -> daemon id
    active: Arc<Mutex<HashMap<String, String>>>,  // delivered job_id -> daemon id
    changed: Arc<watch::Sender<()>>,
}

impl Default for DeliveryTracker {
    fn default() -> Self {
        let (changed, _) = watch::channel(());
        Self {
            pending: Arc::new(Mutex::new(HashMap::new())),
            active: Arc::new(Mutex::new(HashMap::new())),
            changed: Arc::new(changed),
        }
    }
}

impl DeliveryTracker {
    fn delivered(&self, job_id: &str, daemon_id: &str) {
        let job_id = job_id.to_string();
        let daemon_id = daemon_id.to_string();
        self.pending
            .lock()
            .expect("tracker lock")
            .insert(job_id.clone(), daemon_id.clone());
        self.active
            .lock()
            .expect("tracker lock")
            .insert(job_id, daemon_id);
    }

    fn started(&self, job_id: &str) {
        self.pending.lock().expect("tracker lock").remove(job_id);
    }

    fn finished(&self, job_id: &str) {
        self.pending.lock().expect("tracker lock").remove(job_id);
        self.active.lock().expect("tracker lock").remove(job_id);
        self.changed.send_replace(());
    }

    fn clear_daemon(&self, daemon_id: &str) {
        self.active
            .lock()
            .expect("tracker lock")
            .retain(|_, owner| owner != daemon_id);
        self.changed.send_replace(());
    }

    fn has_active(&self, daemon_id: &str) -> bool {
        self.active
            .lock()
            .expect("tracker lock")
            .values()
            .any(|owner| owner == daemon_id)
    }

    fn fail_orphans<S: DbStore>(self, store: Arc<S>, daemon_id: &str) {
        let orphans: Vec<String> = {
            let mut pending = self.pending.lock().expect("tracker lock");
            let ids: Vec<String> = pending
                .iter()
                .filter(|(_, owner)| owner.as_str() == daemon_id)
                .map(|(job_id, _)| job_id.clone())
                .collect();
            ids.into_iter()
                .filter_map(|job_id| pending.remove(&job_id).map(|_| job_id))
                .collect()
        };
        for job_id in orphans {
            self.active.lock().expect("tracker lock").remove(&job_id);
            let store = Arc::clone(&store);
            let daemon_id = daemon_id.to_string();
            tokio::spawn(async move {
                if let Err(error) = store.fail_undelivered(&job_id, &daemon_id).await {
                    warn!(job_id, error = %error, "failed to terminalize undelivered job");
                }
            });
        }
        self.changed.send_replace(());
    }
}

/// The `ProvisionerDaemon` service over a [`DbStore`] + [`AuthProvider`].
pub struct DaemonService<S: DbStore, A: AuthProvider> {
    store: Arc<S>,
    auth: Arc<A>,
    acquirer: Arc<Acquirer<S>>,
    config: ServiceConfig,
    /// Thresholds for the hung/daemonless job timeout detector run by the
    /// reaper started in [`Self::start_background`]. Defaults to
    /// [`JobTimeouts::default()`]; hosts override with
    /// [`Self::with_job_timeouts`].
    job_timeouts: JobTimeouts,
    /// Thresholds for the offline daemon-row retention pass run by the
    /// same reaper tick. Defaults to the enabled seven-day window from
    /// [`DaemonRetention::default()`]; hosts override with
    /// [`Self::with_daemon_retention`].
    daemon_retention: DaemonRetention,
    tracker: DeliveryTracker,
    /// Cancelled by the host at drain time so open acquire streams end
    /// (hyper's graceful shutdown alone waits on the endless stream).
    drain: CancellationToken,
}

impl<S: DbStore, A: AuthProvider> DaemonService<S, A> {
    #[must_use]
    pub fn new(store: Arc<S>, auth: Arc<A>, config: ServiceConfig) -> Self {
        let acquirer = Arc::new(
            Acquirer::new(Arc::clone(&store)).with_intervals(config.backup_poll, config.lease_ttl),
        );
        Self {
            store,
            auth,
            acquirer,
            config,
            job_timeouts: JobTimeouts::default(),
            daemon_retention: DaemonRetention::default(),
            tracker: DeliveryTracker::default(),
            drain: CancellationToken::new(),
        }
    }

    /// Install claim-time external credential resolution without changing the
    /// store or authentication contracts used by existing embedders.
    pub fn set_external_auth_resolver(&self, resolver: Arc<dyn crate::ExternalAuthResolver>) {
        self.acquirer.set_external_auth_resolver(resolver);
    }

    /// Configure the hung/daemonless job timeout detector (worker liveness
    /// reaping) used by the reaper started from [`Self::start_background`].
    /// Deployment-config wiring of these thresholds is a separate lane;
    /// hosts that read operator config pass it through here.
    #[must_use]
    pub fn with_job_timeouts(mut self, timeouts: JobTimeouts) -> Self {
        self.job_timeouts = timeouts;
        self
    }

    /// Configure the offline daemon-row retention pass (reclaiming
    /// `provisioners` rows that stayed offline past the window and hold no
    /// incomplete job) used by the reaper started from
    /// [`Self::start_background`]. Enabled by default with the seven-day
    /// window of [`DaemonRetention::default()`]; pass
    /// [`DaemonRetention::DISABLED`] to keep every row, or tuned values to
    /// change the window or batch bound. Deployment-config wiring of these
    /// thresholds is a separate lane (see
    /// `reports/provisioner-daemon-retention.md`).
    #[must_use]
    pub fn with_daemon_retention(mut self, retention: DaemonRetention) -> Self {
        self.daemon_retention = retention;
        self
    }

    /// Attach the host's drain signal; open acquire streams then terminate
    /// when the token fires (see `DaemonPlane::shutdown`).
    #[must_use]
    pub fn with_drain(mut self, drain: CancellationToken) -> Self {
        self.drain = drain;
        self
    }

    /// Start the domain claim loop and the maintenance reaper: daemon
    /// staleness, the crash reaper, the (when enabled) HA-elected
    /// hung/daemonless job timeout detector, and the (when enabled)
    /// HA-elected offline daemon-row retention pass.
    pub fn start_background(&self) -> Vec<tokio::task::JoinHandle<()>> {
        let cancel = CancellationToken::new();
        vec![
            self.acquirer.clone().spawn(),
            spawn_reaper(
                Arc::clone(&self.store),
                self.config.reaper_interval,
                self.config.stale_after,
                self.job_timeouts,
                self.daemon_retention,
                cancel,
            ),
        ]
    }

    async fn identity(&self, md: &tonic::metadata::MetadataMap) -> Result<Identity, Status> {
        let mut identity = crate::auth::resolve_identity(
            md,
            &*self.auth,
            self.config.default_organization.as_deref(),
        )
        .await?;
        // A PSK daemon declares its organization by name or id, but daemon
        // rows and claim domains are keyed by organization id. Resolve the
        // declaration against the store so an unknown name fails as a
        // permanent rejection (FailedPrecondition: the daemon client exits
        // instead of looping) and a not-yet-provisioned deployment stays
        // retryable. Scoped and session flavors already carry server-side
        // organization truth and are untouched.
        if matches!(identity.flavor, TokenFlavor::PreShared) {
            let declared = identity.organization_id.clone();
            match self.store.resolve_organization_id(&declared).await {
                Ok(Some(resolved)) => identity.organization_id = resolved,
                Ok(None) => {
                    return Err(Status::failed_precondition(format!(
                        "unknown organization {declared:?}: x-libredev-organization must name \
                         an organization that exists in this deployment"
                    )));
                }
                Err(e) => return Err(store_status(e)),
            }
        }
        Ok(identity)
    }

    /// Register (upsert by org+name) the daemon from a fresh handshake and
    /// return its row id.
    async fn register(&self, id: &Identity) -> Result<String, Status> {
        let info = self
            .store
            .register_daemon(&DaemonRegistration {
                organization_id: id.organization_id.clone(),
                key_id: id.key_id.clone(),
                name: id.name.clone(),
                provisioners: id.provisioners.clone(),
                tags: id.tags.clone(),
                api_version: format!("{}.{}", id.proto_major, id.proto_minor),
                build_version: id.build_version.clone(),
            })
            .await
            .map_err(store_status)?;
        Ok(info.id)
    }

    async fn ensure_key_live(&self, id: &Identity) -> Result<(), Status> {
        if self.store.key_exists(&id.key_id).await {
            Ok(())
        } else {
            Err(Status::permission_denied(
                "provisioner key has been revoked",
            ))
        }
    }

    async fn register_new_session(&self, id: &Identity) -> Result<String, Status> {
        self.ensure_key_live(id).await?;
        self.register(id).await
    }

    async fn register_for_job(&self, id: &Identity, job_id: &str) -> Result<String, Status> {
        let daemon_id = self.register(id).await?;
        if self.store.key_exists(&id.key_id).await {
            return Ok(daemon_id);
        }
        let job = self.store.job(job_id).await.map_err(store_status)?;
        if job.lease_owner.as_deref() == Some(daemon_id.as_str()) {
            Ok(daemon_id)
        } else {
            Err(Status::permission_denied(
                "provisioner key has been revoked",
            ))
        }
    }

    async fn track_terminal(&self, job_id: &str) {
        if self
            .store
            .job(job_id)
            .await
            .is_ok_and(|job| job.completed_at.is_some())
        {
            self.tracker.finished(job_id);
        }
    }
}

#[tonic::async_trait]
impl<S: DbStore, A: AuthProvider> ProvisionerDaemon for DaemonService<S, A> {
    type AcquireJobsStream = ServiceStream<pb::AcquiredJob>;
    type UpdateJobStream = ServiceStream<pb::JobSignal>;
    type DownloadFileStream = ServiceStream<pb::FileChunk>;

    async fn acquire_jobs(
        &self,
        request: Request<Streaming<pb::AcquireControl>>,
    ) -> Result<Response<Self::AcquireJobsStream>, Status> {
        let identity = self.identity(request.metadata()).await?;
        let daemon_id = self.register_new_session(&identity).await?;
        info!(daemon_id, name = %identity.name, org = %identity.organization_id, "acquire stream opened");

        let (tx, rx) = mpsc::channel::<pb::AcquiredJob>(1);
        let key = DomainKey::new(
            identity.organization_id.clone(),
            &identity.provisioners,
            identity.tags.clone(),
        );
        let claim_tracker = self.tracker.clone();
        let guard: AcquireGuard<S> = self.acquirer.register_observed(
            key,
            daemon_id.clone(),
            tx.clone(),
            Arc::new(move |job_id, daemon_id| claim_tracker.delivered(job_id, daemon_id)),
        );

        // Drop-side cleanup: terminalize claimed-but-unstarted jobs when
        // this stream ends for any reason.
        let cleanup: Option<Box<dyn Send + 'static>> = Some(Box::new(MoveOnDrop(
            Arc::clone(&self.store),
            self.tracker.clone(),
            daemon_id.clone(),
        )));
        let mut inbound = request.into_inner();
        let store = Arc::clone(&self.store);
        let key_id = identity.key_id.clone();
        let heartbeat = self.config.heartbeat_interval;
        let tracker = self.tracker.clone();
        let drain = self.drain.clone();
        // Revocation stops claims immediately but lets claimed work finish.
        tokio::spawn(async move {
            let mut guard = Some(guard);
            let mut revoked = false;
            let mut changes = tracker.changed.subscribe();
            loop {
                if revoked && !tracker.has_active(&daemon_id) {
                    break;
                }
                tokio::select! {
                    msg = inbound.next() => match msg {
                        Some(Ok(control)) => {
                            if matches!(
                                control.control,
                                Some(pb::acquire_control::Control::Cancel(_))
                            ) {
                                debug!(daemon_id, "CancelAcquire received");
                                break;
                            }
                        }
                        Some(Err(e)) => {
                            debug!(daemon_id, error = %e, "control stream error");
                            break;
                        }
                        None => break,
                    },
                    () = tokio::time::sleep(heartbeat), if !revoked => {
                        let _ = store.touch_daemon(&daemon_id).await;
                        if !store.key_exists(&key_id).await {
                            revoked = true;
                            drop(guard.take());
                            info!(daemon_id, "provisioner key deleted; draining claimed jobs");
                        }
                    },
                    changed = changes.changed(), if revoked => {
                        if changed.is_err() {
                            break;
                        }
                    },
                    // Host drain: end the stream so tonic can finish the
                    // graceful shutdown instead of hanging on an endless RPC.
                    () = drain.cancelled() => break,
                    () = tx.closed() => break,
                }
            }
            drop(guard);
            drop(tx);
        });

        let out = ReceiverStream::new(rx).map(Ok::<_, Status>);
        Ok(Response::new(Box::pin(OutboundStream {
            inner: Box::pin(out),
            cleanup,
            abort: Some(self.drain.clone()),
        })))
    }

    async fn update_job(
        &self,
        request: Request<Streaming<pb::JobUpdate>>,
    ) -> Result<Response<Self::UpdateJobStream>, Status> {
        let identity = self.identity(request.metadata()).await?;
        let mut inbound = request.into_inner();
        let first = inbound
            .next()
            .await
            .ok_or_else(|| Status::invalid_argument("empty UpdateJob stream"))?
            .map_err(|e| Status::internal(format!("update stream: {e}")))?;
        if first.job_id.is_empty() {
            return Err(Status::invalid_argument("UpdateJob requires job_id"));
        }
        let job_id = first.job_id.clone();
        let daemon_id = self.register_for_job(&identity, &job_id).await?;
        let outcome = match apply_update(&self.store, &job_id, &daemon_id, &first).await {
            Ok(outcome) => outcome,
            Err(error) => {
                self.track_terminal(&job_id).await;
                return Err(error);
            }
        };
        self.tracker.started(&job_id);
        // Mark the daemon busy while it streams updates.
        let _ = self
            .store
            .set_daemon_status(&daemon_id, DaemonStatus::Busy)
            .await;

        let (tx, rx) = mpsc::channel::<Result<pb::JobSignal, Status>>(8);
        let store = Arc::clone(&self.store);
        let daemon_for_task = daemon_id.clone();
        let tracker = self.tracker.clone();
        let job_for_task = job_id.clone();
        let mut cancel_rx = self.store.watch_canceled(&job_id);
        let mut wake_rx = self.store.subscribe_wake();
        tokio::spawn(async move {
            let _ = tx
                .send(Ok(pb::JobSignal {
                    canceled: outcome.canceled,
                    variable_values: outcome.variable_values.clone(),
                }))
                .await;
            loop {
                tokio::select! {
                    biased;
                    msg = inbound.next() => match msg {
                        Some(Ok(update)) => {
                            if update.job_id != job_id {
                                let _ = tx.send(Err(Status::invalid_argument(
                                    "UpdateJob stream changed job_id",
                                ))).await;
                                break;
                            }
                            match apply_update(&store, &job_id, &daemon_for_task, &update).await {
                                Ok(out) => {
                                    let canceled = out.canceled;
                                    if tx.send(Ok(pb::JobSignal {
                                        canceled,
                                        variable_values: out.variable_values,
                                    })).await.is_err() {
                                        break;
                                    }
                                    if canceled {
                                        break;
                                    }
                                    let _ = store.touch_daemon(&daemon_for_task).await;
                                }
                                Err(e) => {
                                    let _ = tx.send(Err(e)).await;
                                    break;
                                }
                            }
                        }
                        Some(Err(e)) => {
                            let _ = tx.send(Err(Status::internal(e.to_string()))).await;
                            break;
                        }
                        None => break,
                    },
                    changed = cancel_rx.changed() => {
                        if changed.is_err() {
                            break;
                        }
                        if *cancel_rx.borrow_and_update() {
                            let _ = tx.send(Ok(pb::JobSignal {
                                canceled: true,
                                variable_values: Vec::new(),
                            })).await;
                            break;
                        }
                    },
                    wake = wake_rx.recv() => {
                        match wake {
                            Ok(_) | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                                match store.job(&job_id).await {
                                    Ok(job) if job.completed_at.is_some() => break,
                                    _ => {}
                                }
                            }
                            Err(_) => break,
                        }
                    }
                }
            }
            if store
                .job(&job_for_task)
                .await
                .is_ok_and(|job| job.completed_at.is_some())
            {
                tracker.finished(&job_for_task);
            }
            let _ = store
                .set_daemon_status(&daemon_for_task, DaemonStatus::Idle)
                .await;
        });
        Ok(Response::new(Box::pin(ReceiverStream::new(rx))))
    }

    async fn fail_job(&self, request: Request<pb::FailedJob>) -> Result<Response<()>, Status> {
        let identity = self.identity(request.metadata()).await?;
        let job = request.into_inner();
        let daemon_id = self.register_for_job(&identity, &job.job_id).await?;
        self.store
            .fail_job(&job, &daemon_id)
            .await
            .map_err(store_status)?;
        self.tracker.finished(&job.job_id);
        debug!(job_id = job.job_id, "job failed");
        Ok(Response::new(()))
    }

    async fn complete_job(
        &self,
        request: Request<pb::CompletedJob>,
    ) -> Result<Response<()>, Status> {
        let identity = self.identity(request.metadata()).await?;
        let job = request.into_inner();
        let daemon_id = self.register_for_job(&identity, &job.job_id).await?;
        self.store
            .complete_job(&job, &daemon_id)
            .await
            .map_err(store_status)?;
        self.tracker.finished(&job.job_id);
        debug!(job_id = job.job_id, "job completed");
        Ok(Response::new(()))
    }

    async fn upload_file(
        &self,
        request: Request<Streaming<pb::FileChunk>>,
    ) -> Result<Response<pb::FileRef>, Status> {
        let identity = self.identity(request.metadata()).await?;
        self.register_new_session(&identity).await?;
        let mut inbound = request.into_inner();
        let header = match inbound.next().await {
            Some(Ok(pb::FileChunk {
                chunk: Some(pb::file_chunk::Chunk::Header(h)),
            })) => h,
            Some(Ok(_)) => {
                return Err(Status::invalid_argument("first chunk must be the header"));
            }
            Some(Err(e)) => return Err(Status::internal(e.to_string())),
            None => return Err(Status::invalid_argument("empty upload")),
        };
        if header.size < 0
            || header.size > MAX_FILE_BYTES
            || header.chunks < 0
            || header.kind != pb::FileKind::ModuleArchive as i32
            || (header.size == 0) != (header.chunks == 0)
        {
            return Err(Status::invalid_argument("invalid file header"));
        }
        let expected_size = usize::try_from(header.size)
            .map_err(|_| Status::out_of_range("file size does not fit in memory"))?;
        let mut hasher = Sha256::new();
        let mut data = Vec::with_capacity(expected_size.min(FILE_CHUNK_BYTES));
        let mut seen = 0i32;
        let mut next_piece = 0i32;
        while let Some(chunk) = inbound.next().await {
            let pb::FileChunk { chunk } = chunk?;
            match chunk {
                Some(pb::file_chunk::Chunk::Piece(p)) => {
                    if p.piece_index != next_piece {
                        return Err(Status::invalid_argument("out-of-order chunk piece"));
                    }
                    if p.data.is_empty() || p.data.len() > expected_size.saturating_sub(data.len())
                    {
                        return Err(Status::out_of_range("upload exceeds declared size"));
                    }
                    next_piece = next_piece
                        .checked_add(1)
                        .ok_or_else(|| Status::out_of_range("too many upload chunks"))?;
                    seen = seen
                        .checked_add(1)
                        .ok_or_else(|| Status::out_of_range("too many upload chunks"))?;
                    if seen > header.chunks {
                        return Err(Status::invalid_argument("too many upload chunks"));
                    }
                    hasher.update(&p.data);
                    data.extend_from_slice(&p.data);
                }
                _ => return Err(Status::invalid_argument("unexpected upload chunk")),
            }
        }
        if seen != header.chunks || data.len() != expected_size {
            return Err(Status::invalid_argument(format!(
                "expected {} chunks and {expected_size} bytes, got {seen} chunks and {} bytes",
                header.chunks,
                data.len()
            )));
        }
        let sha = hasher.finalize().to_vec();
        self.store
            .put_file(header.kind, &sha, data)
            .await
            .map_err(store_status)?;
        Ok(Response::new(pb::FileRef {
            sha256: sha,
            kind: header.kind,
        }))
    }

    async fn download_file(
        &self,
        request: Request<pb::FileRef>,
    ) -> Result<Response<Self::DownloadFileStream>, Status> {
        let identity = self.identity(request.metadata()).await?;
        self.register_new_session(&identity).await?;
        let rf = request.into_inner();
        if rf.sha256.len() != 32 || rf.kind != pb::FileKind::ModuleArchive as i32 {
            return Err(Status::invalid_argument("invalid FileRef"));
        }
        let data = self
            .store
            .get_file(rf.kind, &rf.sha256)
            .await
            .map_err(store_status)?
            .ok_or_else(|| Status::not_found("no file with that hash"))?;
        let total = data.len();
        if total > usize::try_from(MAX_FILE_BYTES).expect("positive file limit") {
            return Err(Status::out_of_range(
                "stored file exceeds the transfer limit",
            ));
        }
        let chunks = total.div_ceil(FILE_CHUNK_BYTES);
        let size = i64::try_from(total)
            .map_err(|_| Status::out_of_range("file size does not fit the protocol"))?;
        let chunk_count =
            i32::try_from(chunks).map_err(|_| Status::out_of_range("too many file chunks"))?;
        let mut out = vec![Ok(pb::FileChunk {
            chunk: Some(pb::file_chunk::Chunk::Header(pb::FileHeader {
                kind: rf.kind,
                size,
                chunks: chunk_count,
            })),
        })];
        for (i, piece) in data.chunks(FILE_CHUNK_BYTES).enumerate() {
            let piece_index =
                i32::try_from(i).map_err(|_| Status::out_of_range("too many file chunks"))?;
            out.push(Ok(pb::FileChunk {
                chunk: Some(pb::file_chunk::Chunk::Piece(pb::ChunkPiece {
                    data: piece.to_vec(),
                    piece_index,
                })),
            }));
        }
        Ok(Response::new(Box::pin(futures::stream::iter(out))))
    }
}

/// Build the service, start background loops, and serve `ProvisionerDaemon`
/// on `addr` with TLS and mandatory HTTP/2 ALPN. Runs until the server exits.
pub async fn run_server<S: DbStore, A: AuthProvider>(
    addr: std::net::SocketAddr,
    store: Arc<S>,
    auth: Arc<A>,
    config: ServiceConfig,
    tls: ServerTlsConfig,
) -> Result<(), tonic::transport::Error> {
    let svc = DaemonService::new(store, auth, config);
    let _background = svc.start_background();
    Server::builder()
        .tls_config(tls.into_tonic())?
        .add_service(ProvisionerDaemonServer::new(svc))
        .serve(addr)
        .await
}

/// Plain HTTP/2 loopback helper for tests only: bind an ephemeral port, serve
/// until `shutdown` resolves, and return the address plus the server task handle.
/// Production servers must use [`run_server`] with [`ServerTlsConfig`].
pub async fn serve_ephemeral<S: DbStore, A: AuthProvider>(
    store: Arc<S>,
    auth: Arc<A>,
    config: ServiceConfig,
    shutdown: impl std::future::Future<Output = ()> + Send + 'static,
) -> Result<(std::net::SocketAddr, tokio::task::JoinHandle<()>), std::io::Error> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let svc = DaemonService::new(store, auth, config);
    let _background = svc.start_background();
    let stream = tokio_stream::wrappers::TcpListenerStream::new(listener);
    let server = Server::builder()
        .add_service(ProvisionerDaemonServer::new(svc))
        .serve_with_incoming_shutdown(stream, shutdown);
    Ok((
        addr,
        tokio::spawn(async move {
            if let Err(e) = server.await {
                warn!(error = %e, "provisioner daemon server exited");
            }
        }),
    ))
}
