//! Per-domain job acquirer (spec 06 "Job queue semantics").
//!
//! Daemons are grouped into domains keyed by `(organization, provisioner
//! types, tags)`. At most one claim query runs per domain at a time; wakeups
//! come from the store's `provisioner_job_posted` equivalent plus a backup
//! poll every [`DEFAULT_BACKUP_POLL`]. Each waiting daemon gets one claimed
//! job (the store enforces ordering, tagset containment, and the lease).

use std::collections::{BTreeSet, HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use libredev_proto::provisioner::v1 as pb;
use prost::Message as _;
use tokio::sync::{broadcast, mpsc};
use tracing::{debug, warn};

use crate::store::{Claim, DEFAULT_LEASE_TTL, DbStore, JobKind};
use crate::tags::Tags;

/// Backup poll interval between wakeups (spec 06).
pub const DEFAULT_BACKUP_POLL: Duration = Duration::from_secs(30);

/// Equality key for a provisioning domain.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct DomainKey {
    pub organization_id: String,
    pub provisioners: BTreeSet<String>,
    pub tags: Tags,
}

impl DomainKey {
    #[must_use]
    pub fn new(organization_id: impl Into<String>, provisioners: &[String], tags: Tags) -> Self {
        Self {
            organization_id: organization_id.into(),
            provisioners: provisioners.iter().cloned().collect(),
            tags,
        }
    }
}

pub type ClaimObserver = Arc<dyn Fn(&str, &str) + Send + Sync + 'static>;

struct Waiter {
    daemon_id: String,
    tx: mpsc::Sender<pb::AcquiredJob>,
    observer: Option<ClaimObserver>,
}

struct Domain {
    waiters: Mutex<VecDeque<Waiter>>,
    /// Guards one in-flight claim query per domain.
    polling: AtomicBool,
}

/// Removes a daemon's waiters from its domain when its acquire stream ends.
pub struct AcquireGuard<S: DbStore> {
    acquirer: Arc<Acquirer<S>>,
    key: DomainKey,
    daemon_id: String,
}

impl<S: DbStore> Drop for AcquireGuard<S> {
    fn drop(&mut self) {
        self.acquirer.remove_waiter(&self.key, &self.daemon_id);
    }
}

/// Domain-parallel claim loop over a [`DbStore`].
pub struct Acquirer<S: DbStore> {
    store: Arc<S>,
    domains: Mutex<HashMap<DomainKey, Arc<Domain>>>,
    backup_poll: Duration,
    lease_ttl: chrono::TimeDelta,
    external_auth: Mutex<Option<Arc<dyn ExternalAuthResolver>>>,
}

impl<S: DbStore> Acquirer<S> {
    #[must_use]
    pub fn new(store: Arc<S>) -> Self {
        Self {
            store,
            domains: Mutex::new(HashMap::new()),
            backup_poll: DEFAULT_BACKUP_POLL,
            lease_ttl: DEFAULT_LEASE_TTL,
            external_auth: Mutex::new(None),
        }
    }

    /// Install the control-plane credential resolver used immediately before
    /// each acquired job is delivered. The hook is intentionally set through
    /// interior mutability so existing service construction remains compatible.
    pub fn set_external_auth_resolver(&self, resolver: Arc<dyn ExternalAuthResolver>) {
        *self
            .external_auth
            .lock()
            .expect("external auth resolver lock") = Some(resolver);
    }

    #[must_use]
    pub fn with_intervals(mut self, backup_poll: Duration, lease_ttl: chrono::TimeDelta) -> Self {
        self.backup_poll = backup_poll;
        self.lease_ttl = lease_ttl;
        self
    }

    /// Register a waiting daemon; jobs claimed for its domain flow into
    /// `tx`. The returned guard deregisters the daemon when dropped.
    pub fn register(
        self: &Arc<Self>,
        key: DomainKey,
        daemon_id: String,
        tx: mpsc::Sender<pb::AcquiredJob>,
    ) -> AcquireGuard<S> {
        self.register_inner(key, daemon_id, tx, None)
    }

    /// Register a waiter and observe each claim before it is sent. The
    /// observer lets the connection defer revocation until claimed work ends.
    pub fn register_observed(
        self: &Arc<Self>,
        key: DomainKey,
        daemon_id: String,
        tx: mpsc::Sender<pb::AcquiredJob>,
        observer: ClaimObserver,
    ) -> AcquireGuard<S> {
        self.register_inner(key, daemon_id, tx, Some(observer))
    }

    fn register_inner(
        self: &Arc<Self>,
        key: DomainKey,
        daemon_id: String,
        tx: mpsc::Sender<pb::AcquiredJob>,
        observer: Option<ClaimObserver>,
    ) -> AcquireGuard<S> {
        let mut domains = self.domains.lock().expect("acquirer lock");
        let domain = domains
            .entry(key.clone())
            .or_insert_with(|| {
                Arc::new(Domain {
                    waiters: Mutex::new(VecDeque::new()),
                    polling: AtomicBool::new(false),
                })
            })
            .clone();
        domain
            .waiters
            .lock()
            .expect("waiters lock")
            .push_back(Waiter {
                daemon_id: daemon_id.clone(),
                tx,
                observer,
            });
        AcquireGuard {
            acquirer: Arc::clone(self),
            key,
            daemon_id,
        }
    }

    fn remove_waiter(&self, key: &DomainKey, daemon_id: &str) {
        let domains = self.domains.lock().expect("acquirer lock");
        if let Some(domain) = domains.get(key) {
            domain
                .waiters
                .lock()
                .expect("waiters lock")
                .retain(|w| w.daemon_id != daemon_id);
        }
    }

    /// One pass over all domains with waiting daemons: at most one claim
    /// query per domain. Returns the number of jobs delivered.
    pub async fn drain_once(&self) -> usize {
        let domains = self
            .domains
            .lock()
            .expect("acquirer lock")
            .iter()
            .map(|(k, d)| (k.clone(), Arc::clone(d)))
            .collect::<Vec<_>>();
        let mut delivered = 0;
        for (key, domain) in domains {
            if domain.polling.swap(true, Ordering::AcqRel) {
                continue; // claim query already in flight for this domain
            }
            let outcome = self.claim_for(&key, &domain).await;
            domain.polling.store(false, Ordering::Release);
            delivered += outcome;
        }
        delivered
    }

    async fn claim_for(&self, key: &DomainKey, domain: &Domain) -> usize {
        let waiters: Vec<(String, mpsc::Sender<pb::AcquiredJob>, Option<ClaimObserver>)> = {
            let waiters = domain.waiters.lock().expect("waiters lock");
            waiters
                .iter()
                .map(|waiter| {
                    (
                        waiter.daemon_id.clone(),
                        waiter.tx.clone(),
                        waiter.observer.clone(),
                    )
                })
                .collect()
        };
        let mut delivered = 0;
        for (daemon_id, tx, observer) in waiters {
            let claim = Claim {
                organization_id: key.organization_id.clone(),
                provisioners: key.provisioners.iter().cloned().collect(),
                tags: key.tags.clone(),
                daemon_id: daemon_id.clone(),
                lease_ttl: self.lease_ttl,
            };
            match self.store.claim_job(&claim).await {
                Ok(Some(claimed)) => {
                    let job_id = claimed.job_id.clone();
                    let resolver = self
                        .external_auth
                        .lock()
                        .expect("external auth resolver lock")
                        .clone();
                    let external_auth_providers = match resolver {
                        Some(resolver) => match resolver.resolve(&job_id, &claimed.payload).await {
                            Ok(providers) => providers,
                            Err(_) => {
                                warn!(job_id, "external auth resolution failed; failing job");
                                let failed = pb::FailedJob {
                                    job_id: job_id.clone(),
                                    error: "Required Git authentication could not be resolved. Reconnect the provider and retry the build.".to_owned(),
                                    error_code: "EXTERNAL_AUTH_REQUIRED".to_owned(),
                                    r#type: None,
                                };
                                let _ = self.store.fail_job(&failed, &daemon_id).await;
                                continue;
                            }
                        },
                        None => Vec::new(),
                    };
                    let job = pb::AcquiredJob {
                        job_id: claimed.job_id,
                        created_at_ms: claimed.created_at_ms,
                        provisioner: claimed.provisioner,
                        user_name: claimed.user_name,
                        template_source_archive: claimed.template_source_archive,
                        trace_metadata: Default::default(),
                        external_auth_providers,
                        r#type: decode_payload(claimed.kind, &claimed.payload, &job_id),
                    };
                    if let Some(observer) = observer {
                        observer(&job_id, &claim.daemon_id);
                    }
                    if tx.send(job).await.is_err() {
                        warn!(job_id, daemon = %claim.daemon_id, "acquire stream closed after claim");
                        if let Err(error) =
                            self.store.fail_undelivered(&job_id, &claim.daemon_id).await
                        {
                            warn!(job_id, error = %error, "failed to terminalize undelivered job");
                        }
                    } else {
                        debug!(job_id, domain = ?key, "job claimed");
                        delivered += 1;
                    }
                }
                Ok(None) => {}
                Err(error) => {
                    warn!(error = %error, "claim query failed");
                    break;
                }
            }
        }
        delivered
    }

    /// Run the wake + backup-poll loop until the returned handle is aborted
    /// or the wake channel closes.
    pub fn spawn(self: &Arc<Self>) -> tokio::task::JoinHandle<()> {
        let this = Arc::clone(self);
        let backup_poll = self.backup_poll;
        let store = Arc::clone(&self.store);
        tokio::spawn(async move {
            let mut wake: broadcast::Receiver<u64> = store.subscribe_wake();
            let mut tick = tokio::time::interval(backup_poll);
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            tick.tick().await; // first tick is immediate
            loop {
                tokio::select! {
                    woken = wake.recv() => match woken {
                        Ok(_) | Err(broadcast::error::RecvError::Lagged(_)) => {
                            this.drain_once().await;
                        }
                        Err(broadcast::error::RecvError::Closed) => return,
                    },
                    _ = tick.tick() => {
                        this.drain_once().await;
                    }
                }
            }
        })
    }
}

/// Control-plane hook that resolves short-lived external credentials after a
/// job is claimed and immediately before it is sent to the authenticated
/// daemon. Implementations must return only credentials authorized for the
/// job's workspace owner and immutable template requirements.
#[async_trait::async_trait]
pub trait ExternalAuthResolver: Send + Sync {
    async fn resolve(
        &self,
        job_id: &str,
        payload: &[u8],
    ) -> Result<Vec<pb::ExternalAuthProvider>, crate::store::StoreError>;
}

/// Decode the stored `AcquiredJob` oneof payload; an unknown payload is a
/// server-side bug, surfaced as a job-less acquire rather than a poison.
fn decode_payload(kind: JobKind, payload: &[u8], job_id: &str) -> Option<pb::acquired_job::Type> {
    use pb::acquired_job::Type;
    if payload.is_empty() {
        return None;
    }
    let decoded = match kind {
        JobKind::WorkspaceBuild => pb::WorkspaceBuildJob::decode(payload).map(Type::WorkspaceBuild),
        JobKind::TemplateImport => pb::TemplateImportJob::decode(payload).map(Type::TemplateImport),
        JobKind::TemplateDryRun => pb::TemplateDryRunJob::decode(payload).map(Type::TemplateDryRun),
        JobKind::Unknown => {
            warn!(job_id, "stored job payload has no explicit job kind");
            return None;
        }
    };
    match decoded {
        Ok(job) => Some(job),
        Err(error) => {
            warn!(job_id, %error, "stored job payload does not match its job kind");
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::{DaemonRegistration, InMemoryStore, Initiator, NewJob};
    fn terraform_job(org: &str, initiator: Initiator, tags: Tags) -> NewJob {
        let payload = pb::TemplateImportJob {
            metadata: None,
            user_variable_values: Vec::new(),
        }
        .encode_to_vec();
        NewJob {
            organization_id: org.into(),
            kind: JobKind::TemplateImport,
            initiator,
            initiator_id: "user-1".into(),
            provisioner: "terraform".into(),
            tags,
            user_name: "alice".into(),
            template_source_archive: Vec::new(),
            payload,
        }
    }

    fn tags(pairs: &[(&str, &str)]) -> Tags {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    async fn register(store: &InMemoryStore, name: &str, tags: Tags) -> String {
        store
            .register_daemon(&DaemonRegistration {
                organization_id: "org".into(),
                key_id: format!("key-{name}"),
                name: name.into(),
                provisioners: vec!["terraform".into()],
                tags,
                api_version: "1.0".into(),
                build_version: "test".into(),
            })
            .await
            .expect("register daemon")
            .id
    }

    #[tokio::test]
    async fn claim_order_is_human_first_then_fifo() {
        let store = Arc::new(InMemoryStore::new());
        let acq = Arc::new(Acquirer::new(Arc::clone(&store)));
        let key = DomainKey::new("org", &["terraform".to_string()], Tags::new());
        let (tx1, mut rx1) = mpsc::channel(4);
        let d1 = register(&store, "d1", Tags::new()).await;
        let _g1 = acq.register(key.clone(), d1.clone(), tx1);
        // Automation job enqueued first, human second: human wins.
        let auto = store
            .enqueue_job(terraform_job("org", Initiator::Automation, Tags::new()))
            .await
            .unwrap();
        let human = store
            .enqueue_job(terraform_job("org", Initiator::Human, Tags::new()))
            .await
            .unwrap();
        acq.drain_once().await;
        let first = rx1.recv().await.expect("job");
        assert_eq!(first.job_id, human);
        acq.drain_once().await;
        assert!(rx1.try_recv().is_err(), "a daemon has only one active job");
        store
            .complete_job(
                &pb::CompletedJob {
                    job_id: human,
                    r#type: None,
                },
                &d1,
            )
            .await
            .expect("complete first job");
        acq.drain_once().await;
        let second = rx1.recv().await.expect("job");
        assert_eq!(second.job_id, auto);
    }

    #[tokio::test]
    async fn busy_waiter_does_not_block_the_next_daemon() {
        let store = Arc::new(InMemoryStore::new());
        let acq = Arc::new(Acquirer::new(Arc::clone(&store)));
        let key = DomainKey::new("org", &["terraform".to_string()], Tags::new());
        let (tx1, mut rx1) = mpsc::channel(2);
        let (tx2, mut rx2) = mpsc::channel(2);
        let d1 = register(&store, "d1", Tags::new()).await;
        let d2 = register(&store, "d2", Tags::new()).await;
        let _g1 = acq.register(key.clone(), d1, tx1);
        let _g2 = acq.register(key, d2, tx2);

        let first = store
            .enqueue_job(terraform_job("org", Initiator::Human, Tags::new()))
            .await
            .unwrap();
        acq.drain_once().await;
        assert_eq!(rx1.try_recv().expect("first daemon claim").job_id, first);

        let second = store
            .enqueue_job(terraform_job("org", Initiator::Human, Tags::new()))
            .await
            .unwrap();
        acq.drain_once().await;
        assert_eq!(
            rx2.try_recv().expect("idle daemon remains eligible").job_id,
            second
        );
        assert!(
            rx1.try_recv().is_err(),
            "busy daemon receives no second job"
        );
    }

    #[tokio::test]
    async fn closed_acquire_receiver_fails_the_claimed_job() {
        let store = Arc::new(InMemoryStore::new());
        let acq = Arc::new(Acquirer::new(Arc::clone(&store)));
        let key = DomainKey::new("org", &["terraform".to_string()], Tags::new());
        let (tx, rx) = mpsc::channel(1);
        drop(rx);
        let daemon = register(&store, "d1", Tags::new()).await;
        let _guard = acq.register(key, daemon, tx);
        let job_id = store
            .enqueue_job(terraform_job("org", Initiator::Human, Tags::new()))
            .await
            .unwrap();

        assert_eq!(acq.drain_once().await, 0);
        let job = store.job(&job_id).await.expect("claimed job");
        assert_eq!(job.status, crate::store::JobStatus::Failed);
        assert!(
            job.terminal_error
                .as_deref()
                .is_some_and(|error| error.contains("connection to provisioner daemon d1 broken"))
        );
    }

    #[tokio::test]
    async fn tag_containment_gates_the_claim() {
        let store = Arc::new(InMemoryStore::new());
        let acq = Arc::new(Acquirer::new(Arc::clone(&store)));
        store
            .enqueue_job(terraform_job(
                "org",
                Initiator::Human,
                tags(&[("region", "eu")]),
            ))
            .await
            .unwrap();
        let daemon_tags = tags(&[("region", "us")]);
        let key = DomainKey::new("org", &["terraform".to_string()], daemon_tags.clone());
        let (tx, mut rx) = mpsc::channel(2);
        let d1 = register(&store, "d1", daemon_tags).await;
        let _g = acq.register(key, d1, tx);
        assert_eq!(acq.drain_once().await, 0);
        assert!(rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn one_job_goes_to_exactly_one_of_two_waiters() {
        let store = Arc::new(InMemoryStore::new());
        let acq = Arc::new(Acquirer::new(Arc::clone(&store)));
        let key = DomainKey::new("org", &["terraform".to_string()], Tags::new());
        let (tx1, mut rx1) = mpsc::channel(2);
        let (tx2, mut rx2) = mpsc::channel(2);
        let d1 = register(&store, "d1", Tags::new()).await;
        let d2 = register(&store, "d2", Tags::new()).await;
        let _g1 = acq.register(key.clone(), d1, tx1);
        let _g2 = acq.register(key.clone(), d2, tx2);
        let job = store
            .enqueue_job(terraform_job("org", Initiator::Human, Tags::new()))
            .await
            .unwrap();
        assert_eq!(acq.drain_once().await, 1);
        let got1 = rx1.try_recv().ok();
        let got2 = rx2.try_recv().ok();
        assert_eq!(u8::from(got1.is_some()) + u8::from(got2.is_some()), 1);
        let got = got1.or(got2).expect("one waiter served");
        assert_eq!(got.job_id, job);
    }

    #[tokio::test(start_paused = true)]
    async fn wake_and_backup_poll_both_trigger_claims() {
        let store = Arc::new(InMemoryStore::new());
        let acq = Arc::new(
            Acquirer::new(Arc::clone(&store))
                .with_intervals(Duration::from_millis(200), DEFAULT_LEASE_TTL),
        );
        let key = DomainKey::new("org", &["terraform".to_string()], Tags::new());
        let (tx, mut rx) = mpsc::channel(4);
        let d1 = register(&store, "d1", Tags::new()).await;
        let _g = acq.register(key, d1, tx);
        let handle = acq.spawn();

        // Wake path: enqueue publishes on the store's notify channel.
        let j1 = store
            .enqueue_job(terraform_job("org", Initiator::Human, Tags::new()))
            .await
            .unwrap();
        assert_eq!(rx.recv().await.expect("woken claim").job_id, j1);

        // Backup poll path: detach the wake receiver effect by draining
        // without a wake - enqueue while the store is silent is not
        // possible, so instead verify the interval alone claims a job
        // enqueued after the guard had zero pending wakes.
        handle.abort();
        let acq2 = Arc::new(
            Acquirer::new(Arc::clone(&store))
                .with_intervals(Duration::from_millis(200), DEFAULT_LEASE_TTL),
        );
        let (tx2, mut rx2) = mpsc::channel(4);
        let d2 = register(&store, "d2", Tags::new()).await;
        let _g2 = acq2.register(
            DomainKey::new("org", &["terraform".to_string()], Tags::new()),
            d2,
            tx2,
        );
        let j2 = store
            .enqueue_job(terraform_job("org", Initiator::Human, Tags::new()))
            .await
            .unwrap();
        let handle2 = acq2.spawn();
        // The claim may arrive via a late wake or the 200ms poll; either
        // way it must land well inside 2s of paused time.
        let got = tokio::time::timeout(Duration::from_secs(2), rx2.recv())
            .await
            .expect("backup poll claims")
            .expect("job");
        assert_eq!(got.job_id, j2);
        handle2.abort();
    }

    #[tokio::test]
    async fn guard_drop_stops_delivery() {
        let store = Arc::new(InMemoryStore::new());
        let acq = Arc::new(Acquirer::new(Arc::clone(&store)));
        let key = DomainKey::new("org", &["terraform".to_string()], Tags::new());
        let (tx, mut rx) = mpsc::channel(2);
        let d1 = register(&store, "d1", Tags::new()).await;
        let g = acq.register(key.clone(), d1, tx);
        drop(g);
        store
            .enqueue_job(terraform_job("org", Initiator::Human, Tags::new()))
            .await
            .unwrap();
        assert_eq!(acq.drain_once().await, 0);
        assert!(rx.try_recv().is_err());
        let _ = key;
    }
}
