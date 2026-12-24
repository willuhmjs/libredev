//! Job, daemon, and file state behind the provisioner-daemon gRPC service.
//!
//! The service talks to storage through [`DbStore`]. [`PgStore`] persists
//! the same state in Postgres, while [`InMemoryStore`] implements the
//! claim/lease/terminal semantics for unit tests:
//! human-before-automation then FIFO claim order, tagset containment,
//! lease ownership on every mutating call, the 1 MiB per-job log cap with
//! the single overflow warning line, double-completion rejection, the
//! crash reaper (expired lease + offline daemon => terminal failure, never
//! requeue), and the hung/daemonless job timeout detector (spec 06 "Job
//! queue semantics").

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::{Arc, Mutex, MutexGuard};

use async_trait::async_trait;
use chrono::{DateTime, TimeDelta, Utc};
use libredev_proto::provisioner::v1 as pb;
use prost::Message as _;
use tokio::sync::{broadcast, watch};

use crate::tags::{Tags, normalize_daemon_tags, normalize_tags, session_user_id, tagset_contains};

mod pg;
pub use pg::PgStore;

/// Per-job stored log cap in decoded output bytes (spec 06 log storage).
pub const LOG_CAP_BYTES: usize = 1024 * 1024;
/// Single WARN line stored once when a job's logs overflow the cap.
pub const LOG_OVERFLOW_LINE: &str =
    "Logs exceeded the 1 MiB limit for this job and further logs were dropped.";
/// Default lease TTL; renewed by every `UpdateJob` (spec 06).
pub const DEFAULT_LEASE_TTL: TimeDelta = TimeDelta::seconds(90);
/// A daemon with no contact for this long reports offline (spec 06).
pub const DEFAULT_STALE_INTERVAL: TimeDelta = TimeDelta::seconds(90);

/// Stable `FailedJob.error_code` values (spec 16 section 3.5; closed enum).
pub mod error_codes {
    pub const MISSING_TEMPLATE_PARAMETER: &str = "MISSING_TEMPLATE_PARAMETER";
    pub const REQUIRED_TEMPLATE_VARIABLES: &str = "REQUIRED_TEMPLATE_VARIABLES";
    pub const CANCEL_TIMED_OUT: &str = "CANCEL_TIMED_OUT";
}

/// Who triggered a job; humans outrank automation at claim time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub enum Initiator {
    #[default]
    Human,
    Automation,
}

/// Terminal status of a provisioning job.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum JobStatus {
    #[default]
    Queued,
    Running,
    Succeeded,
    Failed,
    Canceled,
}

/// Daemon availability reported on the daemon row.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DaemonStatus {
    #[default]
    Offline,
    Idle,
    Busy,
}

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("job {0} not found")]
    NotFound(String),
    #[error("job is not owned by this daemon")]
    NotOwner,
    #[error("job already completed")]
    AlreadyCompleted,
    #[error("missing required template variables: {0}")]
    RequiredVariables(String),
    #[error("{0}")]
    PermissionDenied(String),
    /// The request cannot be served yet but may be served later (for
    /// example: the deployment has no organization to resolve against
    /// until initial setup completes). Hosts map this to a retryable
    /// transport status so a waiting daemon keeps polling loudly.
    #[error("{0}")]
    Unavailable(String),
    #[error("{0}")]
    Other(String),
}

pub type StoreResult<T> = Result<T, StoreError>;

fn job_tag_error(error: crate::tags::TagError) -> StoreError {
    StoreError::Other(format!("invalid provisioner job tags: {error}"))
}

fn daemon_tag_error(error: crate::tags::TagError) -> StoreError {
    StoreError::PermissionDenied(format!("invalid provisioner daemon tags: {error}"))
}

/// The concrete `AcquiredJob.type` variant stored in [`NewJob::payload`].
/// Explicit tagging is required because protobuf payloads are not
/// self-describing and different job messages can decode as one another.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum JobKind {
    #[default]
    Unknown,
    WorkspaceBuild,
    TemplateImport,
    TemplateDryRun,
}

/// Request to enqueue a job. `payload` is the prost-encoded message selected
/// by `kind`, stored opaquely until acquisition.
#[derive(Debug, Clone, Default)]
pub struct NewJob {
    pub organization_id: String,
    pub kind: JobKind,
    pub initiator: Initiator,
    pub initiator_id: String,
    pub provisioner: String,
    pub tags: Tags,
    pub user_name: String,
    pub template_source_archive: Vec<u8>,
    pub payload: Vec<u8>,
}

/// One acquirer claim attempt for a (org, types, tags) domain.
#[derive(Debug, Clone)]
pub struct Claim {
    pub organization_id: String,
    pub provisioners: Vec<String>,
    pub tags: Tags,
    pub daemon_id: String,
    pub lease_ttl: TimeDelta,
}

/// A claimed job plus the lease the store installed for `daemon_id`.
#[derive(Debug, Clone)]
pub struct JobClaim {
    pub job_id: String,
    pub kind: JobKind,
    pub created_at_ms: i64,
    pub provisioner: String,
    pub user_name: String,
    pub template_source_archive: Vec<u8>,
    pub payload: Vec<u8>,
}

/// Effect of an `UpdateJob`/schema call on server state.
#[derive(Debug, Clone, Default)]
pub struct UpdateOutcome {
    pub logs_overflowed: bool,
    pub canceled: bool,
    /// Resolved variable values echoed after a schema exchange;
    /// sensitive values arrive redacted from the store.
    pub variable_values: Vec<pb::VariableValue>,
}

/// Daemon registration from an authenticated handshake.
#[derive(Debug, Clone)]
pub struct DaemonRegistration {
    pub organization_id: String,
    pub key_id: String,
    pub name: String,
    pub provisioners: Vec<String>,
    pub tags: Tags,
    pub api_version: String,
    pub build_version: String,
}

#[derive(Debug, Clone)]
pub struct DaemonInfo {
    pub id: String,
    pub organization_id: String,
    pub key_id: String,
    pub name: String,
    pub provisioners: Vec<String>,
    pub tags: Tags,
    pub api_version: String,
    pub build_version: String,
    pub status: DaemonStatus,
    pub last_seen_at: DateTime<Utc>,
}

/// Read-only job snapshot for the API layer and tests.
pub type JobView = JobRecord;

#[derive(Debug, Clone)]
pub struct JobRecord {
    pub id: String,
    pub organization_id: String,
    pub kind: JobKind,
    pub initiator: Initiator,
    pub initiator_id: String,
    pub provisioner: String,
    pub tags: Tags,
    pub user_name: String,
    pub template_source_archive: Vec<u8>,
    pub payload: Vec<u8>,
    pub created_at: DateTime<Utc>,
    pub seq: u64,
    pub started_at: Option<DateTime<Utc>>,
    pub lease_owner: Option<String>,
    pub lease_expires_at: Option<DateTime<Utc>>,
    pub lease_ttl: TimeDelta,
    pub canceled_at: Option<DateTime<Utc>>,
    pub completed_at: Option<DateTime<Utc>>,
    pub status: JobStatus,
    pub logs: Vec<pb::Log>,
    pub log_bytes: usize,
    pub logs_overflowed: bool,
    pub template_variables: Vec<pb::TemplateVariable>,
    pub readme: Vec<u8>,
    pub workspace_tags: Tags,
    pub resolved_values: Vec<pb::VariableValue>,
    /// Whether values were submitted, including an explicit empty list.
    pub resolved_values_set: bool,
    pub terminal_error: Option<String>,
    pub terminal_error_code: Option<String>,
    pub terminal_payload: Vec<u8>,
}

/// True while `daemon_id` holds an unexpired lease.
#[must_use]
pub fn lease_active(job: &JobRecord, now: DateTime<Utc>) -> bool {
    job.completed_at.is_none() && job.lease_expires_at.is_some_and(|t| t > now)
}

/// Terminal failure text the reaper writes for a dead daemon's job.
#[must_use]
pub fn dead_daemon_error(daemon_name: &str) -> String {
    format!("provisioner daemon {daemon_name} died while running this job")
}

/// Default hung threshold for [`JobTimeouts`]: a started job whose owning
/// daemon has not renewed its lease (no `UpdateJob` at all) for this long
/// is failed by the timeout detector even while the daemon connection
/// itself is still online. Must exceed the lease TTL plus the daemon's
/// reconnect backoff so a brief transport blip cannot terminalize a live
/// apply.
pub const DEFAULT_HUNG_AFTER: TimeDelta = TimeDelta::minutes(30);
/// Default pending threshold for [`JobTimeouts`]: a queued job older than
/// this with no online daemon able to claim it is failed as daemonless.
pub const DEFAULT_PENDING_AFTER: TimeDelta = TimeDelta::minutes(10);
/// Default per-pass bound on jobs the timeout detector terminalizes.
pub const DEFAULT_TIMEOUT_BATCH_LIMIT: i64 = 64;

/// Thresholds for the hung/daemonless job timeout detector
/// ([`DbStore::reap_timed_out_jobs`]). A non-positive threshold disables
/// that arm only; the detector runs when at least one arm is positive and
/// `batch_limit` is positive (deployment wiring of these values is a
/// separate lane — see `reports/provisioner-job-timeout-reaper.md`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JobTimeouts {
    /// A started job fails once this much time has passed since its last
    /// daemon progress — the last `UpdateJob` lease renewal, falling back
    /// to `started_at` when no renewal ever landed. Daemon liveness is
    /// deliberately not progress: an online-but-stuck worker still times
    /// out (the gap this detector exists to close).
    pub hung_after: TimeDelta,
    /// A queued job fails once it is at least this old *and* no online
    /// daemon matching its organization, provisioner, and tag set has been
    /// seen within this window. A busy but online fleet never loses work
    /// this way: healthy long queues keep waiting.
    pub pending_after: TimeDelta,
    /// Upper bound on jobs terminalized by one pass (shared by both arms).
    /// A non-positive limit disables the detector.
    pub batch_limit: i64,
}

impl Default for JobTimeouts {
    fn default() -> Self {
        Self {
            hung_after: DEFAULT_HUNG_AFTER,
            pending_after: DEFAULT_PENDING_AFTER,
            batch_limit: DEFAULT_TIMEOUT_BATCH_LIMIT,
        }
    }
}

impl JobTimeouts {
    /// The detector never runs.
    pub const DISABLED: Self = Self {
        hung_after: TimeDelta::zero(),
        pending_after: TimeDelta::zero(),
        batch_limit: 0,
    };

    /// Advisory-lock registry name of the detector's HA election section
    /// (`LockSection::Leader(ELECTION_JOB)` on Postgres; the in-memory
    /// store is single-process and always holds it).
    pub const ELECTION_JOB: &'static str = "provisioner-job-timeout-reaper";

    /// Whether any pass can run.
    #[must_use]
    pub fn enabled(&self) -> bool {
        self.batch_limit > 0
            && (self.hung_after > TimeDelta::zero() || self.pending_after > TimeDelta::zero())
    }
}

/// Why the timeout detector terminalized a job.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimeoutReason {
    /// The owning daemon stopped reporting progress on a started job
    /// ([`JobTimeouts::hung_after`]). Terminal text distinguishes a
    /// crashed/offline owner ([`dead_daemon_error`]) from an
    /// online-but-stuck one ([`hung_daemon_error`]).
    HungWorker,
    /// No online daemon matching the job's claim domain existed while it
    /// sat queued past [`JobTimeouts::pending_after`].
    DaemonlessPending,
}

impl std::fmt::Display for TimeoutReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::HungWorker => f.write_str("hung worker: no lease-renewing progress"),
            Self::DaemonlessPending => {
                f.write_str("daemonless queue: no online daemon can claim this job")
            }
        }
    }
}

/// One job terminalized by [`DbStore::reap_timed_out_jobs`].
#[derive(Debug, Clone)]
pub struct TimeoutFailure {
    pub job_id: String,
    pub reason: TimeoutReason,
    /// Terminal error written to the job row (and echoed as an ERROR log
    /// line so the user sees why in the job's log stream).
    pub error: String,
}

/// Terminal failure text the timeout detector writes for a started job
/// whose owning daemon stopped making progress while still online.
#[must_use]
pub fn hung_daemon_error(daemon_name: &str, hung_after: TimeDelta) -> String {
    format!(
        "provisioner daemon {daemon_name} made no progress on this job for {}s; failing on hung-job timeout",
        hung_after.num_seconds()
    )
}

/// Terminal failure text for a queued job no online daemon can claim.
#[must_use]
pub fn daemonless_pending_error() -> &'static str {
    "no online provisioner daemon can run this job: start or reconnect a daemon matching \
     this organization, provisioner, and tag set, then re-trigger"
}

/// Default offline window for [`DaemonRetention`]: a daemon row that has
/// been offline (no contact) for this long and holds no incomplete job is
/// reclaimed by the reaper's retention pass. Seven days comfortably
/// outlives a long holiday or a weekend-scale outage while still keeping
/// the inventory from accumulating the ghosts of decommissioned hosts.
pub const DEFAULT_DAEMON_RETENTION: TimeDelta = TimeDelta::days(7);
/// Default per-pass bound on daemon rows the retention pass deletes.
pub const DEFAULT_DAEMON_RETENTION_BATCH_LIMIT: i64 = 64;

/// Thresholds for the offline daemon-row retention pass
/// ([`DbStore::prune_offline_daemons`]). A non-positive window or batch
/// limit disables the pass entirely; deployment wiring of these values
/// is a separate lane (see `reports/provisioner-daemon-retention.md`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DaemonRetention {
    /// Minimum age of a daemon row's liveness clock before the row may
    /// be reclaimed. The clock is `last_seen_at`, falling back to
    /// `created_at` for a row whose daemon never connected (the column
    /// is nullable in the schema even though registration always stamps
    /// contact); a row with no readable clock at all is spared.
    pub window: TimeDelta,
    /// Upper bound on rows one pass deletes. A non-positive limit
    /// disables the pass.
    pub batch_limit: i64,
}

impl Default for DaemonRetention {
    fn default() -> Self {
        Self {
            window: DEFAULT_DAEMON_RETENTION,
            batch_limit: DEFAULT_DAEMON_RETENTION_BATCH_LIMIT,
        }
    }
}

impl DaemonRetention {
    /// The retention pass never runs.
    pub const DISABLED: Self = Self {
        window: TimeDelta::zero(),
        batch_limit: 0,
    };

    /// Advisory-lock registry name of the retention pass's HA election
    /// section (`LockSection::Leader(ELECTION_DAEMONS)` on Postgres; the
    /// in-memory store is single-process and always holds it). Distinct
    /// from [`JobTimeouts::ELECTION_JOB`]: the timeout detector and the
    /// row reclaimer may run on different replicas in the same tick.
    pub const ELECTION_DAEMONS: &'static str = "provisioner-daemon-retention";

    /// Whether the pass can run.
    #[must_use]
    pub fn enabled(&self) -> bool {
        self.batch_limit > 0 && self.window > TimeDelta::zero()
    }
}

/// Rows reclaimed by one bounded [`DbStore::prune_offline_daemons`]
/// pass. Counts only — never daemon names, organization ids, key
/// material, or timestamps: the sweep's whole projection surface (log
/// lines, metric labels) stays content-free, which is what makes the
/// counts safe to export as metrics.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DaemonRetentionReport {
    /// Offline rows this pass selected and locked as reclamation
    /// candidates (bounded by [`DaemonRetention::batch_limit`]).
    pub scanned: u64,
    /// `provisioners` rows actually deleted — `scanned` minus rows the
    /// delete recheck found reconnected or busy concurrently.
    pub purged: u64,
}

/// Storage port for the `ProvisionerDaemon` service.
#[async_trait]
pub trait DbStore: Send + Sync + 'static {
    async fn enqueue_job(&self, job: NewJob) -> StoreResult<String>;
    async fn claim_job(&self, claim: &Claim) -> StoreResult<Option<JobClaim>>;
    /// Fail a claimed job that its owning daemon did not start. The daemon
    /// id is checked against the lease so cleanup cannot terminalize another
    /// connection's job.
    async fn fail_undelivered(&self, job_id: &str, daemon_id: &str) -> StoreResult<()>;
    async fn append_logs(
        &self,
        job_id: &str,
        daemon_id: &str,
        logs: &[pb::Log],
    ) -> StoreResult<UpdateOutcome>;
    async fn update_schema(
        &self,
        job_id: &str,
        daemon_id: &str,
        variables: &[pb::TemplateVariable],
        readme: &[u8],
        workspace_tags: &Tags,
    ) -> StoreResult<UpdateOutcome>;
    /// Control-plane write of user-supplied values used by schema validation
    /// and the redacted `JobSignal` echo.
    async fn set_resolved_values(
        &self,
        job_id: &str,
        values: Vec<pb::VariableValue>,
    ) -> StoreResult<()>;
    async fn complete_job(&self, job: &pb::CompletedJob, daemon_id: &str) -> StoreResult<()>;
    async fn fail_job(&self, job: &pb::FailedJob, daemon_id: &str) -> StoreResult<()>;
    /// Cancel through the daemon's cooperative watch. Unclaimed jobs complete
    /// immediately as canceled because no daemon can observe the request.
    async fn cancel_job(&self, job_id: &str) -> StoreResult<()>;
    async fn job(&self, job_id: &str) -> StoreResult<JobView>;
    fn watch_canceled(&self, job_id: &str) -> watch::Receiver<bool>;
    fn subscribe_wake(&self) -> broadcast::Receiver<u64>;

    async fn register_daemon(&self, reg: &DaemonRegistration) -> StoreResult<DaemonInfo>;
    /// Canonicalize a daemon-declared organization (the raw
    /// `x-libredev-organization` value, an organization name or id) into
    /// the organization id that daemon rows and claim domains are keyed
    /// by. `Ok(None)` rejects the declaration because no such organization
    /// exists; [`StoreError::Unavailable`] means the deployment has no
    /// organization yet. The default trusts the declaration verbatim, the
    /// pre-organization-registry behavior stores without an organization
    /// table keep.
    async fn resolve_organization_id(&self, declared: &str) -> StoreResult<Option<String>> {
        Ok(Some(declared.to_owned()))
    }
    async fn touch_daemon(&self, daemon_id: &str) -> StoreResult<()>;
    async fn set_daemon_status(&self, daemon_id: &str, status: DaemonStatus) -> StoreResult<()>;
    async fn daemon_status(&self, daemon_id: &str) -> StoreResult<DaemonStatus>;
    async fn key_exists(&self, key_id: &str) -> bool;
    async fn mark_stale_daemons_offline(
        &self,
        now: DateTime<Utc>,
        stale_after: TimeDelta,
    ) -> StoreResult<()>;
    /// Fail jobs whose lease expired while their daemon is offline;
    /// never requeues. Returns the failed job ids.
    async fn reap_expired_leases(&self, now: DateTime<Utc>) -> StoreResult<Vec<String>>;

    /// Fail started jobs whose owning daemon stopped making progress
    /// (`hung_after`) and queued jobs that no online daemon can claim
    /// (`pending_after`); never requeues — applies are not idempotent and
    /// a user re-triggers. Returns the terminalized jobs.
    ///
    /// Each candidate's status and update time are rechecked under a row
    /// lock before it fails, so a daemon that resumed (renewed the lease)
    /// or a job that terminalized concurrently is left alone. Every failed
    /// job gets a terminal ERROR log line and a projection wake.
    ///
    /// The Postgres implementation is an HA-elected detector: it first
    /// wins the transaction-scoped advisory lock of
    /// `LockSection::Leader(JobTimeouts::ELECTION_JOB)`; when a peer
    /// replica holds the section it skips cleanly (`Ok(vec![])`) and
    /// retries on the next tick. The in-memory store is single-process,
    /// and its global mutex is the row lock the rechecks run under.
    async fn reap_timed_out_jobs(
        &self,
        now: DateTime<Utc>,
        timeouts: &JobTimeouts,
    ) -> StoreResult<Vec<TimeoutFailure>>;

    /// Delete `provisioners` rows for daemons that stayed offline past
    /// [`DaemonRetention::window`] and hold no incomplete job; returns
    /// the pass counts. Historical `provisioner_jobs` rows are never
    /// touched — queue history outlives the daemon row (the schema
    /// carries no foreign key), and `worker_id` stays as the historical
    /// attribution.
    ///
    /// The liveness clock is `last_seen_at` falling back to
    /// `created_at` for a never-connected row; a row with no readable
    /// clock at all is spared (fail closed, never deleted on a guess).
    /// Candidates are selected oldest-contact-first up to
    /// [`DaemonRetention::batch_limit`], and offline status plus the
    /// absence of incomplete jobs are **rechecked inside the delete
    /// itself**: a daemon that reconnects (its registration upsert flips
    /// the row back to idle) or a job that lands concurrently keeps its
    /// row, never forced. Reclaiming a row frees its (organization,
    /// name) pair, so a replacement daemon may bind the name — under a
    /// different key too; the "daemon name is already bound to another
    /// key" registration conflict only exists while the row lives.
    ///
    /// The Postgres implementation is an HA-elected sweep like the
    /// timeout detector: it first wins the transaction-scoped advisory
    /// lock of `LockSection::Leader(DaemonRetention::ELECTION_DAEMONS)`;
    /// when a peer replica holds the section it skips cleanly (a zeroed
    /// report) and retries on the next tick. The in-memory store is
    /// single-process, and its global mutex is the row lock the rechecks
    /// run under.
    async fn prune_offline_daemons(
        &self,
        now: DateTime<Utc>,
        retention: &DaemonRetention,
    ) -> StoreResult<DaemonRetentionReport>;

    async fn put_file(&self, kind: i32, sha256: &[u8], data: Vec<u8>) -> StoreResult<()>;
    async fn get_file(&self, kind: i32, sha256: &[u8]) -> StoreResult<Option<Vec<u8>>>;
}

/// In-memory [`DbStore`] with production-faithful claim/lease/terminal
/// semantics; used by tests and embedded single-process setups.
#[derive(Clone)]
pub struct InMemoryStore {
    inner: Arc<Mutex<Inner>>,
}

#[derive(Default)]
struct Inner {
    jobs: Vec<JobRecord>,
    daemons: HashMap<String, DaemonInfo>,
    keys: HashMap<String, bool>,
    /// Seeded organization registry (lowercased name -> id). `None` keeps
    /// declaration pass-through; `Some` switches
    /// [`DbStore::resolve_organization_id`] to strict resolution like the
    /// Postgres-backed store.
    organizations: Option<BTreeMap<String, String>>,
    files: HashMap<(i32, Vec<u8>), Vec<u8>>,
    seq: u64,
    wake_tx: Option<broadcast::Sender<u64>>,
    cancel_tx: HashMap<String, watch::Sender<bool>>,
}

impl Default for InMemoryStore {
    fn default() -> Self {
        Self {
            inner: Arc::new(Mutex::new(Inner {
                wake_tx: Some(broadcast::channel(64).0),
                ..Inner::default()
            })),
        }
    }
}

impl InMemoryStore {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Install a provisioner key as existing (or deleted) for revocation checks.
    pub fn set_key(&self, key_id: &str, exists: bool) {
        self.inner
            .lock()
            .expect("store lock")
            .keys
            .insert(key_id.to_string(), exists);
    }

    /// Replace the organization registry used by
    /// [`DbStore::resolve_organization_id`], switching the store from
    /// pass-through declarations to strict name-or-id resolution like the
    /// Postgres-backed store. An empty slice models a deployment whose
    /// initial setup has not created any organization yet.
    pub fn set_organizations(&self, organizations: &[(&str, &str)]) {
        let map = organizations
            .iter()
            .map(|(name, id)| (name.to_lowercase(), (*id).to_string()))
            .collect();
        self.lock().organizations = Some(map);
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().expect("store lock")
    }

    /// Snapshot of the registered daemons for tests and embedded setups.
    #[must_use]
    pub fn daemons(&self) -> Vec<DaemonInfo> {
        self.lock().daemons.values().cloned().collect()
    }

    /// Test-only: move a daemon's liveness clock and status by hand, so
    /// tests age rows into the past instead of sleeping for days. The
    /// same surface the staleness sweep and the retention pass mutate.
    #[cfg(test)]
    pub(crate) fn age_daemon(
        &self,
        id: &str,
        status: DaemonStatus,
        last_seen_at: chrono::DateTime<Utc>,
    ) {
        let daemon = self
            .lock()
            .daemons
            .get_mut(id)
            .expect("daemon must be registered first");
        daemon.status = status;
        daemon.last_seen_at = last_seen_at;
    }

    fn wake(inner: &mut Inner) {
        if let Some(tx) = &inner.wake_tx {
            let _ = tx.send(1);
        }
    }

    fn cancel_flag(inner: &mut Inner, job_id: &str) -> bool {
        inner
            .jobs
            .iter()
            .find(|j| j.id == job_id)
            .is_some_and(|j| j.canceled_at.is_some())
    }

    fn canceled_rx(inner: &mut Inner, job_id: &str) -> watch::Receiver<bool> {
        let value = Self::cancel_flag(inner, job_id);
        inner
            .cancel_tx
            .entry(job_id.to_string())
            .or_insert_with(|| watch::channel(value).0)
            .subscribe()
    }

    fn touch_cancel(inner: &mut Inner, job_id: &str) {
        let value = Self::cancel_flag(inner, job_id);
        if let Some(tx) = inner.cancel_tx.get(job_id) {
            tx.send_replace(value);
        }
    }

    fn record(job: NewJob, seq: u64) -> JobRecord {
        JobRecord {
            id: uuid::Uuid::now_v7().to_string(),
            organization_id: job.organization_id,
            kind: job.kind,
            initiator: job.initiator,
            initiator_id: job.initiator_id,
            provisioner: job.provisioner,
            tags: job.tags,
            user_name: job.user_name,
            template_source_archive: job.template_source_archive,
            payload: job.payload,
            created_at: Utc::now(),
            seq,
            started_at: None,
            lease_owner: None,
            lease_expires_at: None,
            lease_ttl: DEFAULT_LEASE_TTL,
            canceled_at: None,
            completed_at: None,
            status: JobStatus::Queued,
            logs: Vec::new(),
            log_bytes: 0,
            logs_overflowed: false,
            template_variables: Vec::new(),
            readme: Vec::new(),
            workspace_tags: Tags::new(),
            resolved_values: Vec::new(),
            resolved_values_set: false,
            terminal_error: None,
            terminal_error_code: None,
            terminal_payload: Vec::new(),
        }
    }
}

impl InMemoryStore {
    /// Control-plane-side test hook: values a user supplied for a job.
    pub fn set_resolved_values(&self, job_id: &str, values: Vec<pb::VariableValue>) {
        if let Some(job) = self.lock().jobs.iter_mut().find(|j| j.id == job_id) {
            job.resolved_values = values;
            job.resolved_values_set = true;
        }
    }
}

/// Redacted echo of resolved values (sensitive outputs never leave here).
fn redacted(values: &[pb::VariableValue]) -> Vec<pb::VariableValue> {
    values
        .iter()
        .map(|v| pb::VariableValue {
            name: v.name.clone(),
            value: if v.sensitive {
                String::new()
            } else {
                v.value.clone()
            },
            sensitive: v.sensitive,
        })
        .collect()
}

fn missing_required_variables(
    variables: &[pb::TemplateVariable],
    resolved: Option<&[pb::VariableValue]>,
) -> Vec<String> {
    let Some(resolved) = resolved else {
        return Vec::new();
    };
    variables
        .iter()
        .filter(|variable| {
            variable.required
                && variable.default_value.is_empty()
                && !resolved
                    .iter()
                    .any(|value| value.name == variable.name && !value.value.is_empty())
        })
        .map(|variable| variable.name.clone())
        .collect()
}

fn check_running_owner(job: &JobRecord, daemon_id: &str) -> StoreResult<()> {
    if job.completed_at.is_some() {
        return Err(StoreError::AlreadyCompleted);
    }
    if job.lease_owner.as_deref() != Some(daemon_id) {
        return Err(StoreError::NotOwner);
    }
    Ok(())
}

fn append_logs_locked(job: &mut JobRecord, logs: &[pb::Log]) {
    for log in logs {
        if job.logs_overflowed {
            continue;
        }
        if job.log_bytes + log.output.len() > LOG_CAP_BYTES {
            job.logs_overflowed = true;
            job.logs.push(pb::Log {
                source: pb::LogSource::ProvisionerDaemon as i32,
                level: pb::LogLevel::Warn as i32,
                created_at_ms: Utc::now().timestamp_millis(),
                stage: log.stage.clone(),
                output: LOG_OVERFLOW_LINE.to_string(),
            });
            continue;
        }
        job.log_bytes += log.output.len();
        job.logs.push(log.clone());
    }
}

fn outcome(job: &JobRecord) -> UpdateOutcome {
    UpdateOutcome {
        logs_overflowed: job.logs_overflowed,
        canceled: job.canceled_at.is_some(),
        variable_values: redacted(&job.resolved_values),
    }
}

/// Terminalize one job the timeout detector gave up on. Preserves the
/// FAIL, never-requeue rule (a completed row is never claimable again) and
/// emits the terminal ERROR log line through the same capped append path
/// as daemon logs. A canceled job keeps its canceled verdict, exactly like
/// the crash reaper.
fn terminalize_timed_out(job: &mut JobRecord, now: DateTime<Utc>, error: &str) {
    job.completed_at = Some(now);
    job.status = if job.canceled_at.is_some() {
        JobStatus::Canceled
    } else {
        JobStatus::Failed
    };
    job.terminal_error = Some(error.to_string());
    append_logs_locked(
        job,
        &[pb::Log {
            source: pb::LogSource::ProvisionerDaemon as i32,
            level: pb::LogLevel::Error as i32,
            created_at_ms: now.timestamp_millis(),
            stage: "Timing out".to_string(),
            output: error.to_string(),
        }],
    );
}
#[async_trait]
impl DbStore for InMemoryStore {
    async fn enqueue_job(&self, job: NewJob) -> StoreResult<String> {
        let tags = normalize_tags(&job.tags, Some(&job.initiator_id)).map_err(job_tag_error)?;
        let mut job = job;
        job.tags = tags;
        let mut inner = self.lock();
        inner.seq += 1;
        let record = Self::record(job, inner.seq);
        let id = record.id.clone();
        inner.jobs.push(record);
        Self::wake(&mut inner);
        Ok(id)
    }

    async fn claim_job(&self, claim: &Claim) -> StoreResult<Option<JobClaim>> {
        let mut inner = self.lock();
        let now = Utc::now();
        let daemon = inner
            .daemons
            .get(&claim.daemon_id)
            .cloned()
            .ok_or_else(|| StoreError::PermissionDenied("daemon is not registered".into()))?;
        let daemon_tags =
            normalize_daemon_tags(&daemon.tags, &daemon.key_id).map_err(daemon_tag_error)?;
        let claim_tags = normalize_tags(&claim.tags, session_user_id(&daemon.key_id))
            .map_err(daemon_tag_error)?;
        let claim_provisioners: BTreeSet<_> = claim.provisioners.iter().collect();
        let daemon_provisioners: BTreeSet<_> = daemon.provisioners.iter().collect();
        if daemon.organization_id != claim.organization_id
            || daemon_tags != claim_tags
            || daemon_provisioners != claim_provisioners
        {
            return Err(StoreError::PermissionDenied(
                "claim domain does not match the authenticated daemon".into(),
            ));
        }
        if !inner.keys.get(&daemon.key_id).copied().unwrap_or(true) {
            return Err(StoreError::PermissionDenied(
                "provisioner key has been revoked".into(),
            ));
        }
        if inner.jobs.iter().any(|job| {
            job.completed_at.is_none() && job.lease_owner.as_deref() == Some(&claim.daemon_id)
        }) {
            return Ok(None);
        }
        let mut candidates: Vec<usize> = inner
            .jobs
            .iter()
            .enumerate()
            .filter(|(_, j)| {
                j.started_at.is_none()
                    && j.completed_at.is_none()
                    && j.canceled_at.is_none()
                    && j.organization_id == claim.organization_id
                    && claim.provisioners.contains(&j.provisioner)
                    && tagset_contains(&claim_tags, &j.tags)
            })
            .map(|(i, _)| i)
            .collect();
        candidates.sort_by_key(|&i| {
            let j = &inner.jobs[i];
            (j.initiator == Initiator::Automation, j.created_at, j.seq)
        });
        let Some(&idx) = candidates.first() else {
            return Ok(None);
        };
        let job = &mut inner.jobs[idx];
        job.started_at = Some(now);
        job.lease_owner = Some(claim.daemon_id.clone());
        job.lease_expires_at = Some(now + claim.lease_ttl);
        job.lease_ttl = claim.lease_ttl;
        job.status = JobStatus::Running;
        Ok(Some(JobClaim {
            job_id: job.id.clone(),
            kind: job.kind,
            created_at_ms: job.created_at.timestamp_millis(),
            provisioner: job.provisioner.clone(),
            user_name: job.user_name.clone(),
            template_source_archive: job.template_source_archive.clone(),
            payload: job.payload.clone(),
        }))
    }

    async fn fail_undelivered(&self, job_id: &str, daemon_id: &str) -> StoreResult<()> {
        let mut inner = self.lock();
        let daemon_name = inner
            .daemons
            .get(daemon_id)
            .map_or_else(|| daemon_id.to_string(), |daemon| daemon.name.clone());
        let job = inner
            .jobs
            .iter_mut()
            .find(|j| j.id == job_id)
            .ok_or_else(|| StoreError::NotFound(job_id.to_string()))?;
        if job.completed_at.is_some() {
            return Ok(());
        }
        if job.lease_owner.as_deref() != Some(daemon_id) {
            return Err(StoreError::NotOwner);
        }
        job.completed_at = Some(Utc::now());
        job.status = JobStatus::Failed;
        job.terminal_error = Some(format!(
            "connection to provisioner daemon {daemon_name} broken"
        ));
        job.terminal_error_code = None;
        Self::wake(&mut inner);
        Ok(())
    }

    async fn append_logs(
        &self,
        job_id: &str,
        daemon_id: &str,
        logs: &[pb::Log],
    ) -> StoreResult<UpdateOutcome> {
        let mut inner = self.lock();
        let job = inner
            .jobs
            .iter_mut()
            .find(|j| j.id == job_id)
            .ok_or_else(|| StoreError::NotFound(job_id.to_string()))?;
        check_running_owner(job, daemon_id)?;
        job.lease_expires_at = Some(Utc::now() + job.lease_ttl);
        append_logs_locked(job, logs);
        Ok(outcome(job))
    }

    async fn update_schema(
        &self,
        job_id: &str,
        daemon_id: &str,
        variables: &[pb::TemplateVariable],
        readme: &[u8],
        workspace_tags: &Tags,
    ) -> StoreResult<UpdateOutcome> {
        let mut inner = self.lock();
        let job = inner
            .jobs
            .iter_mut()
            .find(|j| j.id == job_id)
            .ok_or_else(|| StoreError::NotFound(job_id.to_string()))?;
        check_running_owner(job, daemon_id)?;
        job.lease_expires_at = Some(Utc::now() + job.lease_ttl);
        if !variables.is_empty() {
            job.template_variables = variables.to_vec();
        }
        if !readme.is_empty() {
            job.readme = readme.to_vec();
        }
        if !workspace_tags.is_empty() {
            job.workspace_tags.clone_from(workspace_tags);
        }
        let missing = missing_required_variables(
            &job.template_variables,
            job.resolved_values_set
                .then_some(job.resolved_values.as_slice()),
        );
        if !missing.is_empty() {
            let message = missing.join(", ");
            job.completed_at = Some(Utc::now());
            job.status = JobStatus::Failed;
            job.terminal_error = Some(format!("missing required template variables: {message}"));
            job.terminal_error_code = Some(error_codes::REQUIRED_TEMPLATE_VARIABLES.to_string());
            job.terminal_payload = pb::FailedJob {
                job_id: job.id.clone(),
                error: format!("missing required template variables: {message}"),
                error_code: error_codes::REQUIRED_TEMPLATE_VARIABLES.to_string(),
                r#type: None,
            }
            .encode_to_vec();
            Self::wake(&mut inner);
            return Err(StoreError::RequiredVariables(message));
        }
        Ok(outcome(job))
    }

    async fn set_resolved_values(
        &self,
        job_id: &str,
        values: Vec<pb::VariableValue>,
    ) -> StoreResult<()> {
        InMemoryStore::set_resolved_values(self, job_id, values);
        Ok(())
    }

    async fn complete_job(&self, job: &pb::CompletedJob, daemon_id: &str) -> StoreResult<()> {
        let mut inner = self.lock();
        let rec = inner
            .jobs
            .iter_mut()
            .find(|j| j.id == job.job_id)
            .ok_or_else(|| StoreError::NotFound(job.job_id.clone()))?;
        check_running_owner(rec, daemon_id)?;
        rec.completed_at = Some(Utc::now());
        rec.status = if rec.canceled_at.is_some() {
            JobStatus::Canceled
        } else {
            JobStatus::Succeeded
        };
        rec.terminal_payload = job.encode_to_vec();
        Self::wake(&mut inner);
        Ok(())
    }

    async fn fail_job(&self, job: &pb::FailedJob, daemon_id: &str) -> StoreResult<()> {
        let mut inner = self.lock();
        let rec = inner
            .jobs
            .iter_mut()
            .find(|j| j.id == job.job_id)
            .ok_or_else(|| StoreError::NotFound(job.job_id.clone()))?;
        check_running_owner(rec, daemon_id)?;
        rec.completed_at = Some(Utc::now());
        rec.status = if rec.canceled_at.is_some() {
            JobStatus::Canceled
        } else {
            JobStatus::Failed
        };
        rec.terminal_error = Some(job.error.clone());
        rec.terminal_error_code = Some(job.error_code.clone());
        rec.terminal_payload = job.encode_to_vec();
        Self::wake(&mut inner);
        Ok(())
    }

    async fn cancel_job(&self, job_id: &str) -> StoreResult<()> {
        let mut inner = self.lock();
        let job = inner
            .jobs
            .iter_mut()
            .find(|j| j.id == job_id)
            .ok_or_else(|| StoreError::NotFound(job_id.to_string()))?;
        if job.completed_at.is_some() {
            return Err(StoreError::AlreadyCompleted);
        }
        let now = Utc::now();
        job.canceled_at = Some(now);
        if job.started_at.is_none() {
            // Nobody can observe a cooperative cancellation for an unclaimed
            // job. Complete it as canceled instead of leaving queue rows in a
            // permanent canceling state.
            job.completed_at = Some(now);
            job.status = JobStatus::Canceled;
        }
        Self::touch_cancel(&mut inner, job_id);
        Ok(())
    }

    async fn job(&self, job_id: &str) -> StoreResult<JobView> {
        self.lock()
            .jobs
            .iter()
            .find(|j| j.id == job_id)
            .cloned()
            .ok_or_else(|| StoreError::NotFound(job_id.to_string()))
    }

    fn watch_canceled(&self, job_id: &str) -> watch::Receiver<bool> {
        Self::canceled_rx(&mut self.lock(), job_id)
    }

    fn subscribe_wake(&self) -> broadcast::Receiver<u64> {
        self.lock()
            .wake_tx
            .as_ref()
            .expect("wake channel")
            .subscribe()
    }

    async fn register_daemon(&self, reg: &DaemonRegistration) -> StoreResult<DaemonInfo> {
        let tags = normalize_daemon_tags(&reg.tags, &reg.key_id).map_err(daemon_tag_error)?;
        let mut inner = self.lock();
        let existing = inner
            .daemons
            .iter()
            .find(|(_, d)| d.organization_id == reg.organization_id && d.name == reg.name)
            .map(|(id, _)| id.clone());
        let info = if let Some(id) = existing {
            let d = inner.daemons.get_mut(&id).expect("registered daemon");
            if d.key_id != reg.key_id {
                return Err(StoreError::PermissionDenied(
                    "daemon name is already bound to another key".into(),
                ));
            }
            d.provisioners.clone_from(&reg.provisioners);
            d.tags = tags.clone();
            d.api_version.clone_from(&reg.api_version);
            d.build_version.clone_from(&reg.build_version);
            d.last_seen_at = Utc::now();
            d.status = DaemonStatus::Idle;
            d.clone()
        } else {
            let d = DaemonInfo {
                id: uuid::Uuid::now_v7().to_string(),
                organization_id: reg.organization_id.clone(),
                key_id: reg.key_id.clone(),
                name: reg.name.clone(),
                provisioners: reg.provisioners.clone(),
                tags,
                api_version: reg.api_version.clone(),
                build_version: reg.build_version.clone(),
                status: DaemonStatus::Idle,
                last_seen_at: Utc::now(),
            };
            inner.daemons.insert(d.id.clone(), d.clone());
            d
        };
        Ok(info)
    }

    async fn resolve_organization_id(&self, declared: &str) -> StoreResult<Option<String>> {
        let Some(organizations) = &self.lock().organizations else {
            return Ok(Some(declared.to_owned()));
        };
        if organizations.is_empty() {
            return Err(StoreError::Unavailable(
                "the deployment has no organization yet: complete initial setup before \
                 connecting a provisioner daemon"
                    .into(),
            ));
        }
        let by_name = organizations.get(&declared.to_lowercase()).cloned();
        Ok(by_name.or_else(|| {
            organizations
                .values()
                .find(|id| id.as_str() == declared)
                .cloned()
        }))
    }

    async fn touch_daemon(&self, daemon_id: &str) -> StoreResult<()> {
        let mut inner = self.lock();
        let d = inner
            .daemons
            .get_mut(daemon_id)
            .ok_or_else(|| StoreError::NotFound(daemon_id.to_string()))?;
        d.last_seen_at = Utc::now();
        if d.status == DaemonStatus::Offline {
            d.status = DaemonStatus::Idle;
        }
        Ok(())
    }

    async fn set_daemon_status(&self, daemon_id: &str, status: DaemonStatus) -> StoreResult<()> {
        let mut inner = self.lock();
        let d = inner
            .daemons
            .get_mut(daemon_id)
            .ok_or_else(|| StoreError::NotFound(daemon_id.to_string()))?;
        d.status = status;
        d.last_seen_at = Utc::now();
        Ok(())
    }

    async fn daemon_status(&self, daemon_id: &str) -> StoreResult<DaemonStatus> {
        self.lock()
            .daemons
            .get(daemon_id)
            .map(|d| d.status)
            .ok_or_else(|| StoreError::NotFound(daemon_id.to_string()))
    }

    async fn key_exists(&self, key_id: &str) -> bool {
        self.lock().keys.get(key_id).copied().unwrap_or(true)
    }

    async fn mark_stale_daemons_offline(
        &self,
        now: DateTime<Utc>,
        stale_after: TimeDelta,
    ) -> StoreResult<()> {
        let mut inner = self.lock();
        for d in inner.daemons.values_mut() {
            if d.status != DaemonStatus::Offline && now - d.last_seen_at > stale_after {
                d.status = DaemonStatus::Offline;
            }
        }
        Ok(())
    }

    async fn reap_expired_leases(&self, now: DateTime<Utc>) -> StoreResult<Vec<String>> {
        let mut inner = self.lock();
        let daemons: HashMap<String, (DaemonStatus, String)> = inner
            .daemons
            .iter()
            .map(|(id, d)| (id.clone(), (d.status, d.name.clone())))
            .collect();
        let mut failed = Vec::new();
        for job in &mut inner.jobs {
            let expired = job.completed_at.is_none()
                && job.started_at.is_some()
                && job.lease_expires_at.is_some_and(|t| t <= now);
            if !expired {
                continue;
            }
            let owner = job.lease_owner.clone().unwrap_or_default();
            let Some((DaemonStatus::Offline, name)) = daemons.get(&owner) else {
                continue;
            };
            let name = name.clone();
            job.completed_at = Some(now);
            job.status = if job.canceled_at.is_some() {
                JobStatus::Canceled
            } else {
                JobStatus::Failed
            };
            job.terminal_error = Some(dead_daemon_error(&name));
            failed.push(job.id.clone());
        }
        if !failed.is_empty() {
            Self::wake(&mut inner);
        }
        Ok(failed)
    }

    async fn reap_timed_out_jobs(
        &self,
        now: DateTime<Utc>,
        timeouts: &JobTimeouts,
    ) -> StoreResult<Vec<TimeoutFailure>> {
        if !timeouts.enabled() {
            return Ok(Vec::new());
        }
        let hung_floor = now - timeouts.hung_after;
        let pending_floor = now - timeouts.pending_after;
        let mut inner = self.lock();
        // The store mutex is the in-memory row lock: every status and
        // time recheck below is atomic against daemon updates.
        let owners: HashMap<String, (DaemonStatus, String)> = inner
            .daemons
            .iter()
            .map(|(id, d)| (id.clone(), (d.status, d.name.clone())))
            .collect();
        // Online daemons seen inside the pending window whose tags
        // normalize. A daemon whose tags fail to normalize can never
        // claim, so it never rescues a pending job (fail closed).
        let mut eligible: Vec<(String, Vec<String>, Tags)> = Vec::new();
        for d in inner.daemons.values() {
            if d.status == DaemonStatus::Offline || d.last_seen_at <= pending_floor {
                continue;
            }
            let Ok(tags) = normalize_daemon_tags(&d.tags, &d.key_id) else {
                continue;
            };
            eligible.push((
                d.organization_id.clone(),
                d.provisioners.clone(),
                tags,
            ));
        }
        let mut failures: Vec<TimeoutFailure> = Vec::new();
        for job in &mut inner.jobs {
            if failures.len() as i64 >= timeouts.batch_limit {
                break;
            }
            if job.completed_at.is_some() {
                continue;
            }
            if job.started_at.is_some() {
                if timeouts.hung_after <= TimeDelta::zero() {
                    continue;
                }
                // A live lease is live daemon progress, by definition.
                if lease_active(job, now) {
                    continue;
                }
                // Lease renewal (every UpdateJob) is the job's daemon
                // progress clock: append/update_schema set
                // `lease_expires_at = now + ttl`, so `expires - ttl` is
                // the last update. Fall back to `started_at` for a job
                // that never renewed at all.
                let Some(last_progress) = job
                    .lease_expires_at
                    .and_then(|expires| expires.checked_sub_signed(job.lease_ttl))
                    .or(job.started_at)
                else {
                    continue;
                };
                if last_progress > hung_floor {
                    continue;
                }
                let (status, name) = job
                    .lease_owner
                    .as_deref()
                    .and_then(|owner| owners.get(owner))
                    .cloned()
                    .unwrap_or((DaemonStatus::Offline, "unknown".to_string()));
                // An offline owner keeps the precise crash wording; the
                // online-but-stuck case gets the timeout wording.
                let error = if status == DaemonStatus::Offline {
                    dead_daemon_error(&name)
                } else {
                    hung_daemon_error(&name, timeouts.hung_after)
                };
                terminalize_timed_out(job, now, &error);
                failures.push(TimeoutFailure {
                    job_id: job.id.clone(),
                    reason: TimeoutReason::HungWorker,
                    error,
                });
            } else {
                if timeouts.pending_after <= TimeDelta::zero() {
                    continue;
                }
                if job.created_at > pending_floor {
                    continue;
                }
                // Org/provisioner/tag claim-domain eligibility against
                // online daemons with recent contact. Any eligible daemon
                // means the queue can still drain: leave the job queued.
                let served = eligible.iter().any(|(org, provisioners, tags)| {
                    org == &job.organization_id
                        && provisioners.contains(&job.provisioner)
                        && tagset_contains(tags, &job.tags)
                });
                if served {
                    continue;
                }
                let error = daemonless_pending_error().to_owned();
                terminalize_timed_out(job, now, &error);
                failures.push(TimeoutFailure {
                    job_id: job.id.clone(),
                    reason: TimeoutReason::DaemonlessPending,
                    error,
                });
            }
        }
        if !failures.is_empty() {
            Self::wake(&mut inner);
        }
        Ok(failures)
    }

    async fn prune_offline_daemons(
        &self,
        now: DateTime<Utc>,
        retention: &DaemonRetention,
    ) -> StoreResult<DaemonRetentionReport> {
        if !retention.enabled() {
            return Ok(DaemonRetentionReport::default());
        }
        let floor = now - retention.window;
        let mut inner = self.lock();
        // The store mutex is the in-memory row lock: the offline-status,
        // liveness-clock, and incomplete-job rechecks below are atomic
        // against registration, heartbeat, and claim traffic — the same
        // protection the Postgres delete recheck gives under row locks.
        let mut candidates: Vec<(DateTime<Utc>, String)> = inner
            .daemons
            .iter()
            .filter(|(_, daemon)| {
                daemon.status == DaemonStatus::Offline && daemon.last_seen_at <= floor
            })
            .filter(|(id, _)| {
                // An incomplete job (claimed and not yet terminal) still
                // attributed to this row keeps it alive: queue history
                // needs the worker to resolve against, and a late
                // terminal report must still find its daemon.
                !inner.jobs.iter().any(|job| {
                    job.completed_at.is_none() && job.lease_owner.as_deref() == Some(id.as_str())
                })
            })
            .map(|(id, daemon)| (daemon.last_seen_at, id.clone()))
            .collect();
        // Oldest contact first: a bounded pass converges on the ancient
        // tail and leaves recent offline rows for their reconnect.
        candidates.sort();
        candidates.truncate(retention.batch_limit as usize);
        // `scanned` counts the rows this pass claimed, matching the
        // Postgres pass's `LIMIT`-bounded candidate selection (a
        // backlog beyond the bound shows up across successive passes).
        let scanned = u64::try_from(candidates.len()).unwrap_or(u64::MAX);
        let mut purged: u64 = 0;
        for (_, id) in candidates {
            if inner.daemons.remove(&id).is_some() {
                purged += 1;
            }
        }
        Ok(DaemonRetentionReport { scanned, purged })
    }

    async fn put_file(&self, kind: i32, sha256: &[u8], data: Vec<u8>) -> StoreResult<()> {
        self.lock().files.insert((kind, sha256.to_vec()), data);
        Ok(())
    }

    async fn get_file(&self, kind: i32, sha256: &[u8]) -> StoreResult<Option<Vec<u8>>> {
        Ok(self.lock().files.get(&(kind, sha256.to_vec())).cloned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const USER_A: &str = "11111111-1111-4111-8111-111111111111";
    const USER_B: &str = "22222222-2222-4222-8222-222222222222";

    fn tags(pairs: &[(&str, &str)]) -> Tags {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    fn new_job(provisioner: &str, initiator: Initiator, t: Tags) -> NewJob {
        NewJob {
            organization_id: "org-1".into(),
            initiator,
            provisioner: provisioner.into(),
            tags: t,
            user_name: "alice".into(),
            ..Default::default()
        }
    }

    fn claim(daemon: &str, provisioners: &[&str], t: Tags) -> Claim {
        Claim {
            organization_id: "org-1".into(),
            provisioners: provisioners.iter().map(|p| p.to_string()).collect(),
            tags: t,
            daemon_id: daemon.into(),
            lease_ttl: TimeDelta::seconds(90),
        }
    }

    fn register(s: &InMemoryStore, daemon: &str, provisioners: &[&str], tags: Tags) {
        let info = DaemonInfo {
            id: daemon.into(),
            organization_id: "org-1".into(),
            key_id: format!("key-{daemon}"),
            name: daemon.into(),
            provisioners: provisioners.iter().map(|p| p.to_string()).collect(),
            tags,
            api_version: "1.0".into(),
            build_version: "test".into(),
            status: DaemonStatus::Idle,
            last_seen_at: Utc::now(),
        };
        s.lock().daemons.insert(daemon.into(), info);
    }

    async fn register_in_org(
        s: &InMemoryStore,
        organization_id: &str,
        name: &str,
        key_id: String,
        tags: Tags,
    ) -> String {
        s.register_daemon(&DaemonRegistration {
            organization_id: organization_id.into(),
            key_id,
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

    async fn claimed(s: &InMemoryStore, daemon: &str, provisioner: &str) -> String {
        register(s, daemon, &[provisioner], Tags::new());
        let j = s
            .claim_job(&claim(daemon, &[provisioner], Tags::new()))
            .await
            .unwrap()
            .expect("job");
        j.job_id
    }

    #[tokio::test]
    async fn claim_orders_human_before_fifo() {
        let s = InMemoryStore::new();
        let auto = s
            .enqueue_job(new_job("terraform", Initiator::Automation, Tags::new()))
            .await
            .unwrap();
        let human = s
            .enqueue_job(new_job("terraform", Initiator::Human, Tags::new()))
            .await
            .unwrap();
        assert_eq!(claimed(&s, "d1", "terraform").await, human);
        assert_eq!(claimed(&s, "d2", "terraform").await, auto);
        register(&s, "d3", &["terraform"], Tags::new());
        assert!(
            s.claim_job(&claim("d3", &["terraform"], Tags::new()))
                .await
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn claim_filters_by_type_and_tag_containment() {
        let s = InMemoryStore::new();
        let other = s
            .enqueue_job(new_job("echo", Initiator::Human, Tags::new()))
            .await
            .unwrap();
        register(&s, "d1", &["terraform"], Tags::new());
        assert!(
            s.claim_job(&claim("d1", &["terraform"], Tags::new()))
                .await
                .unwrap()
                .is_none()
        );
        assert_eq!(claimed(&s, "d1", "echo").await, other);
        let tagged = s
            .enqueue_job(new_job(
                "terraform",
                Initiator::Human,
                tags(&[("region", "eu")]),
            ))
            .await
            .unwrap();
        // Daemon tags must be a superset of the job's, per key AND value.
        register(&s, "d2", &["terraform"], tags(&[("region", "us")]));
        assert!(
            s.claim_job(&claim("d2", &["terraform"], tags(&[("region", "us")])))
                .await
                .unwrap()
                .is_none()
        );
        register(&s, "d2", &["terraform"], Tags::new());
        assert!(
            s.claim_job(&claim("d2", &["terraform"], Tags::new()))
                .await
                .unwrap()
                .is_none()
        );
        register(
            &s,
            "d2",
            &["terraform"],
            tags(&[("region", "eu"), ("extra", "1")]),
        );
        let got = s
            .claim_job(&claim(
                "d2",
                &["terraform"],
                tags(&[("region", "eu"), ("extra", "1")]),
            ))
            .await
            .unwrap()
            .expect("superset claims");
        assert_eq!(got.job_id, tagged);
    }

    #[tokio::test]
    async fn scope_owner_tag_matrix_matches_acquirer_contract() {
        let organization = tags(&[("scope", "organization"), ("owner", "")]);
        let tagged_organization = tags(&[
            ("scope", "organization"),
            ("owner", ""),
            ("environment", "on-prem"),
        ]);
        let double_organization = tags(&[
            ("scope", "organization"),
            ("owner", ""),
            ("environment", "on-prem"),
            ("datacenter", "chicago"),
        ]);
        let user_a = tags(&[("scope", "user"), ("owner", USER_A)]);
        let user_b = tags(&[("scope", "user"), ("owner", USER_B)]);
        let user_tagged = tags(&[
            ("scope", "user"),
            ("owner", USER_A),
            ("environment", "on-prem"),
        ]);
        let user_double = tags(&[
            ("scope", "user"),
            ("owner", USER_A),
            ("environment", "on-prem"),
            ("datacenter", "chicago"),
        ]);
        let cases = [
            (
                "untagged organization job",
                organization.clone(),
                organization.clone(),
                true,
                false,
            ),
            (
                "tagged organization job",
                tagged_organization.clone(),
                tagged_organization.clone(),
                true,
                false,
            ),
            (
                "daemon has extra organization tag",
                tagged_organization.clone(),
                double_organization.clone(),
                true,
                false,
            ),
            (
                "double-tagged organization job",
                double_organization.clone(),
                double_organization.clone(),
                true,
                false,
            ),
            ("same user", user_a.clone(), user_a.clone(), true, false),
            (
                "user daemon has extra tag",
                user_a.clone(),
                user_tagged.clone(),
                true,
                false,
            ),
            (
                "user job and daemon have same tag",
                user_tagged.clone(),
                user_tagged.clone(),
                true,
                false,
            ),
            (
                "user daemon has extra tag",
                user_tagged.clone(),
                user_double.clone(),
                true,
                false,
            ),
            (
                "user job and daemon have multiple tags",
                user_double.clone(),
                user_double.clone(),
                true,
                false,
            ),
            (
                "untagged daemon and tagged job",
                tagged_organization.clone(),
                organization.clone(),
                false,
                false,
            ),
            (
                "tagged daemon and untagged job",
                organization.clone(),
                tagged_organization.clone(),
                false,
                false,
            ),
            (
                "double-tagged daemon and tagged job",
                double_organization.clone(),
                tagged_organization.clone(),
                false,
                false,
            ),
            (
                "differing organization tags",
                double_organization.clone(),
                tags(&[
                    ("scope", "organization"),
                    ("owner", ""),
                    ("environment", "on-prem"),
                    ("datacenter", "new_york"),
                ]),
                false,
                false,
            ),
            (
                "user daemon and organization job",
                organization.clone(),
                user_a.clone(),
                false,
                false,
            ),
            (
                "different user",
                user_b.clone(),
                user_a.clone(),
                false,
                false,
            ),
            (
                "organization daemon and user job",
                user_a.clone(),
                organization.clone(),
                false,
                false,
            ),
            (
                "organization daemon and tagged user job",
                user_tagged.clone(),
                organization.clone(),
                false,
                false,
            ),
            (
                "user daemon and tagged user job",
                user_tagged.clone(),
                user_a.clone(),
                false,
                false,
            ),
            (
                "user daemon has fewer tags than user job",
                user_double.clone(),
                user_tagged.clone(),
                false,
                false,
            ),
            (
                "differing user tags",
                tags(&[
                    ("scope", "user"),
                    ("owner", USER_A),
                    ("environment", "on-prem"),
                    ("datacenter", "new_york"),
                ]),
                user_double.clone(),
                false,
                false,
            ),
            (
                "matching tags in different organization",
                tagged_organization.clone(),
                tagged_organization.clone(),
                false,
                true,
            ),
        ];

        for (name, job_tags, daemon_tags, expected, unmatched_org) in cases {
            let store = InMemoryStore::new();
            let job_owner = job_tags
                .get(crate::tags::OWNER_TAG)
                .cloned()
                .unwrap_or_else(|| USER_A.to_string());
            let mut job = new_job("terraform", Initiator::Human, job_tags);
            job.initiator_id = job_owner;
            let job_id = store.enqueue_job(job).await.expect("enqueue");

            let daemon_owner = daemon_tags
                .get(crate::tags::OWNER_TAG)
                .cloned()
                .unwrap_or_else(|| USER_A.to_string());
            let key_id = if daemon_tags.get(crate::tags::SCOPE_TAG).map(String::as_str)
                == Some(crate::tags::SCOPE_USER)
            {
                format!("session:{daemon_owner}")
            } else {
                format!("psk:key-{name}")
            };
            let daemon_org = if unmatched_org { "org-2" } else { "org-1" };
            let daemon =
                register_in_org(&store, daemon_org, name, key_id, daemon_tags.clone()).await;
            let claim = Claim {
                organization_id: daemon_org.into(),
                provisioners: vec!["terraform".into()],
                tags: daemon_tags,
                daemon_id: daemon,
                lease_ttl: TimeDelta::seconds(90),
            };
            let claimed = store.claim_job(&claim).await.expect("claim attempt");
            if expected {
                assert_eq!(claimed.expect(name).job_id, job_id, "{name}");
            } else {
                assert!(claimed.is_none(), "{name} must not claim");
                assert_eq!(
                    store.job(&job_id).await.unwrap().status,
                    JobStatus::Queued,
                    "{name}"
                );
            }
        }
    }

    #[tokio::test]
    async fn enqueue_and_handshake_normalize_reserved_tags_fail_closed() {
        let store = InMemoryStore::new();
        let user_id = uuid::Uuid::now_v7().to_string();
        let mut user_job = new_job(
            "terraform",
            Initiator::Human,
            tags(&[("scope", "user"), ("owner", "spoofed")]),
        );
        user_job.initiator_id = user_id.clone();
        let user_job_id = store.enqueue_job(user_job).await.expect("user job");
        let stored = store.job(&user_job_id).await.unwrap();
        assert_eq!(stored.tags[crate::tags::SCOPE_TAG], "user");
        assert_eq!(stored.tags[crate::tags::OWNER_TAG], user_id);

        let organization_job = store
            .enqueue_job(new_job(
                "terraform",
                Initiator::Human,
                tags(&[("scope", "organization"), ("owner", "spoofed")]),
            ))
            .await
            .expect("organization job");
        let stored = store.job(&organization_job).await.unwrap();
        assert_eq!(stored.tags[crate::tags::OWNER_TAG], "");

        let invalid = store
            .enqueue_job(new_job(
                "terraform",
                Initiator::Human,
                tags(&[("scope", "invalid")]),
            ))
            .await;
        assert!(invalid.is_err(), "invalid scopes fail closed");

        let session = register_in_org(
            &store,
            "org-1",
            "session-daemon",
            format!("session:{user_id}"),
            tags(&[("scope", "organization"), ("owner", "spoofed")]),
        )
        .await;
        let daemon = store
            .daemons()
            .into_iter()
            .find(|d| d.id == session)
            .unwrap();
        assert_eq!(daemon.tags[crate::tags::SCOPE_TAG], "user");
        assert_eq!(daemon.tags[crate::tags::OWNER_TAG], user_id);

        let psk_user = store
            .register_daemon(&DaemonRegistration {
                organization_id: "org-1".into(),
                key_id: "psk:key-user".into(),
                name: "psk-user".into(),
                provisioners: vec!["terraform".into()],
                tags: tags(&[("scope", "user"), ("owner", &user_id)]),
                api_version: "1.0".into(),
                build_version: "test".into(),
            })
            .await;
        assert!(psk_user.is_err(), "PSK cannot invent a user owner");
    }

    #[tokio::test]
    async fn claim_installs_lease_and_owner() {
        let s = InMemoryStore::new();
        s.enqueue_job(new_job("terraform", Initiator::Human, Tags::new()))
            .await
            .unwrap();
        let id = claimed(&s, "d1", "terraform").await;
        let j = s.job(&id).await.unwrap();
        assert!(j.started_at.is_some());
        assert_eq!(j.lease_owner.as_deref(), Some("d1"));
        assert!(lease_active(&j, Utc::now()));
        assert_eq!(j.status, JobStatus::Running);
        // A claimed job is never claimable again.
        register(&s, "d2", &["terraform"], Tags::new());
        assert!(
            s.claim_job(&claim("d2", &["terraform"], Tags::new()))
                .await
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn updates_require_lease_ownership() {
        let s = InMemoryStore::new();
        s.enqueue_job(new_job("terraform", Initiator::Human, Tags::new()))
            .await
            .unwrap();
        let id = claimed(&s, "d1", "terraform").await;
        let log = || {
            vec![pb::Log {
                output: "hello".into(),
                ..Default::default()
            }]
        };
        assert!(matches!(
            s.append_logs("missing", "d1", &log()).await,
            Err(StoreError::NotFound(_))
        ));
        assert!(matches!(
            s.append_logs(&id, "d2", &log()).await,
            Err(StoreError::NotOwner)
        ));
        let before = s.job(&id).await.unwrap();
        s.append_logs(&id, "d1", &log()).await.unwrap();
        let after = s.job(&id).await.unwrap();
        assert!(after.lease_expires_at >= before.lease_expires_at);
        assert_eq!(after.logs.len(), 1);
    }

    #[tokio::test]
    async fn logs_cap_at_1mib_with_single_overflow_line() {
        let s = InMemoryStore::new();
        s.enqueue_job(new_job("terraform", Initiator::Human, Tags::new()))
            .await
            .unwrap();
        let id = claimed(&s, "d1", "terraform").await;
        let big = vec![pb::Log {
            output: "x".repeat(512 * 1024),
            ..Default::default()
        }];
        s.append_logs(&id, "d1", &big).await.unwrap();
        s.append_logs(&id, "d1", &big).await.unwrap();
        assert!(!s.job(&id).await.unwrap().logs_overflowed);
        let out = s.append_logs(&id, "d1", &big).await.unwrap();
        assert!(out.logs_overflowed);
        s.append_logs(&id, "d1", &big).await.unwrap();
        let j = s.job(&id).await.unwrap();
        assert!(j.logs_overflowed);
        assert_eq!(j.logs.len(), 3, "two data lines plus one terminal warning");
        let warn = &j.logs[2];
        assert_eq!(warn.level, pb::LogLevel::Warn as i32);
        assert_eq!(warn.output, LOG_OVERFLOW_LINE);
        assert!(j.log_bytes <= LOG_CAP_BYTES);
    }

    #[tokio::test]
    async fn double_completion_rejected_and_cancel_wins_status() {
        let s = InMemoryStore::new();
        s.enqueue_job(new_job("terraform", Initiator::Human, Tags::new()))
            .await
            .unwrap();
        let id = claimed(&s, "d1", "terraform").await;
        let done = pb::CompletedJob {
            job_id: id.clone(),
            r#type: None,
        };
        s.complete_job(&done, "d1").await.unwrap();
        assert!(matches!(
            s.complete_job(&done, "d1").await,
            Err(StoreError::AlreadyCompleted)
        ));
        let fail = pb::FailedJob {
            job_id: id.clone(),
            ..Default::default()
        };
        assert!(matches!(
            s.fail_job(&fail, "d1").await,
            Err(StoreError::AlreadyCompleted)
        ));
        // Wrong daemon cannot complete.
        let id2 = {
            s.enqueue_job(new_job("terraform", Initiator::Human, Tags::new()))
                .await
                .unwrap();
            claimed(&s, "d1", "terraform").await
        };
        let done2 = pb::CompletedJob {
            job_id: id2.clone(),
            r#type: None,
        };
        assert!(matches!(
            s.complete_job(&done2, "d2").await,
            Err(StoreError::NotOwner)
        ));
        // Canceled then completed -> terminal status canceled.
        s.cancel_job(&id2).await.unwrap();
        s.complete_job(&done2, "d1").await.unwrap();
        assert_eq!(s.job(&id2).await.unwrap().status, JobStatus::Canceled);
    }
}

#[cfg(test)]
mod maintenance_tests {
    use super::*;

    fn tags(pairs: &[(&str, &str)]) -> Tags {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    fn reg(name: &str) -> DaemonRegistration {
        DaemonRegistration {
            organization_id: "org-1".into(),
            key_id: "key-1".into(),
            name: name.into(),
            provisioners: vec!["terraform".into()],
            tags: Tags::new(),
            api_version: "1.0".into(),
            build_version: "test".into(),
        }
    }

    fn new_job() -> NewJob {
        NewJob {
            organization_id: "org-1".into(),
            initiator: Initiator::Human,
            provisioner: "terraform".into(),
            user_name: "alice".into(),
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn reaper_fails_expired_offline_and_never_requeues() {
        let s = InMemoryStore::new();
        let d = s.register_daemon(&reg("dead-daemon")).await.unwrap();
        s.enqueue_job(new_job()).await.unwrap();
        let claim = Claim {
            organization_id: "org-1".into(),
            provisioners: vec!["terraform".into()],
            tags: Tags::new(),
            daemon_id: d.id.clone(),
            lease_ttl: TimeDelta::seconds(5),
        };
        let job_id = s.claim_job(&claim).await.unwrap().unwrap().job_id;

        // Lease still active: nothing to do.
        assert!(s.reap_expired_leases(Utc::now()).await.unwrap().is_empty());
        // Lease expired but daemon still online (idle): not reaped.
        let future = Utc::now() + TimeDelta::seconds(10);
        assert!(s.reap_expired_leases(future).await.unwrap().is_empty());
        // Offline owner + expired lease: terminal failure, error names it.
        s.set_daemon_status(&d.id, DaemonStatus::Offline)
            .await
            .unwrap();
        let failed = s.reap_expired_leases(future).await.unwrap();
        assert_eq!(failed, vec![job_id.clone()]);
        let j = s.job(&job_id).await.unwrap();
        assert_eq!(j.status, JobStatus::Failed);
        assert_eq!(
            j.terminal_error.as_deref(),
            Some("provisioner daemon dead-daemon died while running this job")
        );
        // Never requeued: no claim can pick it up again.
        let other = s.register_daemon(&reg("other")).await.unwrap();
        let claim2 = Claim {
            daemon_id: other.id,
            lease_ttl: TimeDelta::seconds(90),
            ..claim
        };
        assert!(s.claim_job(&claim2).await.unwrap().is_none());
    }

    fn timeouts(hung: i64, pending: i64, batch: i64) -> JobTimeouts {
        JobTimeouts {
            hung_after: TimeDelta::seconds(hung),
            pending_after: TimeDelta::seconds(pending),
            batch_limit: batch,
        }
    }

    /// Age the only open job's created/lease clocks by hand: the detector
    /// takes `now` as a parameter, so tests move state into the past
    /// instead of sleeping.
    fn age_open_job(s: &InMemoryStore, idx: usize, age: TimeDelta) {
        let mut inner = s.inner.lock().unwrap();
        let job = &mut inner.jobs[idx];
        job.created_at -= age;
        if let Some(expires) = job.lease_expires_at {
            job.lease_expires_at = Some(expires - age);
        }
    }

    fn claim_for(d: &DaemonInfo, lease: TimeDelta) -> Claim {
        Claim {
            organization_id: "org-1".into(),
            provisioners: vec!["terraform".into()],
            tags: Tags::new(),
            daemon_id: d.id.clone(),
            lease_ttl: lease,
        }
    }

    #[tokio::test]
    async fn timeout_detector_fails_online_but_hung_worker() {
        let s = InMemoryStore::new();
        let d = s.register_daemon(&reg("stuck-daemon")).await.unwrap();
        s.enqueue_job(new_job()).await.unwrap();
        // 5s lease so the hung threshold (30s) can pass while the daemon
        // is still online: exactly the gap the crash reaper cannot see.
        let job_id = s
            .claim_job(&claim_for(&d, TimeDelta::seconds(5)))
            .await
            .unwrap()
            .unwrap()
            .job_id;

        // 25s after the last lease renewal: below threshold, untouched.
        let t = Utc::now();
        assert!(
            s.reap_timed_out_jobs(t + TimeDelta::seconds(25), &timeouts(30, 0, 64))
                .await
                .unwrap()
                .is_empty()
        );
        // 30s with no UpdateJob renewal: failed online-stuck, and the
        // daemon never left the queue as claimable again.
        let failures = s
            .reap_timed_out_jobs(t + TimeDelta::seconds(30), &timeouts(30, 0, 64))
            .await
            .unwrap();
        assert_eq!(failures.len(), 1);
        assert_eq!(failures[0].job_id, job_id);
        assert_eq!(failures[0].reason, TimeoutReason::HungWorker);
        let j = s.job(&job_id).await.unwrap();
        assert_eq!(j.status, JobStatus::Failed);
        assert_eq!(
            j.terminal_error.as_deref(),
            Some(
                "provisioner daemon stuck-daemon made no progress on this job for 30s; \
                 failing on hung-job timeout"
            )
        );
        // Terminal ERROR line in the job's own log stream.
        let logs = s.inner.lock().unwrap().jobs[0].logs.clone();
        let last = logs.last().expect("terminal log line");
        assert_eq!(last.level, pb::LogLevel::Error as i32);
        assert_eq!(last.output, j.terminal_error.unwrap());
        // FAIL, never requeue.
        let other = s.register_daemon(&reg("other")).await.unwrap();
        assert!(
            s.claim_job(&claim_for(&other, TimeDelta::seconds(90)))
                .await
                .unwrap()
                .is_none()
        );
        // A dead row is not reconsidered on later passes.
        assert!(
            s.reap_timed_out_jobs(
                Utc::now() + TimeDelta::minutes(10),
                &timeouts(30, 0, 64)
            )
            .await
            .unwrap()
            .is_empty()
        );
    }

    #[tokio::test]
    async fn timeout_detector_uses_renewals_and_respects_live_leases() {
        let s = InMemoryStore::new();
        let d = s.register_daemon(&reg("d1")).await.unwrap();
        s.enqueue_job(new_job()).await.unwrap();
        let claim = claim_for(&d, TimeDelta::seconds(90));
        let job_id = s.claim_job(&claim).await.unwrap().unwrap().job_id;
        // Age the job past hung_after while the lease is still live: a
        // live lease is daemon progress by definition, so it is spared.
        age_open_job(&s, 0, TimeDelta::seconds(60));
        assert!(
            s.reap_timed_out_jobs(Utc::now(), &timeouts(30, 0, 64))
                .await
                .unwrap()
                .is_empty()
        );
        // An UpdateJob heartbeat (append_logs renews the lease) resets
        // the progress clock: after the job ages past hung_after again,
        // the renewal is still inside the window and it survives.
        s.append_logs(
            &job_id,
            &d.id,
            &[pb::Log {
                source: pb::LogSource::Provisioner as i32,
                level: pb::LogLevel::Debug as i32,
                created_at_ms: 0,
                stage: String::new(),
                output: "still working".into(),
            }],
        )
        .await
        .unwrap();
        age_open_job(&s, 0, TimeDelta::seconds(100));
        assert!(
            s.reap_timed_out_jobs(Utc::now(), &timeouts(30, 0, 64))
                .await
                .unwrap()
                .is_empty()
        );
        // Silence after the renewal: once the renewed lease ages out it
        // fails as an online-but-stuck worker.
        let failures = s
            .reap_timed_out_jobs(Utc::now() + TimeDelta::seconds(25), &timeouts(30, 0, 64))
            .await
            .unwrap();
        assert_eq!(failures.len(), 1);
        assert_eq!(failures[0].reason, TimeoutReason::HungWorker);
        // An offline owner past the hung window keeps the crash wording
        // (overlap with the crash reaper resolves to the precise text).
        let d2 = s.register_daemon(&reg("crashed")).await.unwrap();
        s.enqueue_job(new_job()).await.unwrap();
        let second = s
            .claim_job(&claim_for(&d2, TimeDelta::seconds(5)))
            .await
            .unwrap()
            .unwrap()
            .job_id;
        age_open_job(&s, 1, TimeDelta::seconds(40));
        s.set_daemon_status(&d2.id, DaemonStatus::Offline)
            .await
            .unwrap();
        let failures = s
            .reap_timed_out_jobs(Utc::now(), &timeouts(30, 0, 64))
            .await
            .unwrap();
        assert_eq!(failures.len(), 1);
        assert_eq!(failures[0].job_id, second);
        assert_eq!(
            failures[0].error,
            "provisioner daemon crashed died while running this job"
        );
    }

    #[tokio::test]
    async fn timeout_detector_spares_live_leases_and_disabled_arms() {
        let s = InMemoryStore::new();
        let d = s.register_daemon(&reg("d1")).await.unwrap();
        s.enqueue_job(new_job()).await.unwrap();
        // Long active lease: even aged, it is unreachable while live.
        let job_id = s
            .claim_job(&claim_for(&d, TimeDelta::hours(2)))
            .await
            .unwrap()
            .unwrap()
            .job_id;
        age_open_job(&s, 0, TimeDelta::minutes(45));
        assert!(
            s.reap_timed_out_jobs(Utc::now(), &timeouts(30, 30, 64))
                .await
                .unwrap()
                .is_empty()
        );
        // Disabled detector: every arm off, open jobs all survive.
        assert!(
            s.reap_timed_out_jobs(Utc::now(), &JobTimeouts::DISABLED)
                .await
                .unwrap()
                .is_empty()
        );
        // hung_after = 0 disables only the hung arm: the only daemon is
        // now offline (so it rescues nothing) and an aged queued job
        // fails daemonless while the live-lease worker stays Running.
        s.set_daemon_status(&d.id, DaemonStatus::Offline)
            .await
            .unwrap();
        s.enqueue_job(new_job()).await.unwrap();
        age_open_job(&s, 1, TimeDelta::seconds(31));
        let failures = s
            .reap_timed_out_jobs(Utc::now(), &timeouts(0, 30, 64))
            .await
            .unwrap();
        assert_eq!(failures.len(), 1);
        assert_eq!(failures[0].reason, TimeoutReason::DaemonlessPending);
        assert_eq!(s.job(&job_id).await.unwrap().status, JobStatus::Running);
    }

    #[tokio::test]
    async fn timeout_detector_fails_daemonless_pending_and_never_requeues() {
        let s = InMemoryStore::new();
        s.enqueue_job(new_job()).await.unwrap();
        // Young: still waiting, no matter that nobody is around.
        assert!(
            s.reap_timed_out_jobs(Utc::now(), &timeouts(0, 10, 64))
                .await
                .unwrap()
                .is_empty()
        );
        age_open_job(&s, 0, TimeDelta::seconds(10));
        let failures = s
            .reap_timed_out_jobs(Utc::now(), &timeouts(0, 10, 64))
            .await
            .unwrap();
        assert_eq!(failures.len(), 1);
        assert_eq!(failures[0].reason, TimeoutReason::DaemonlessPending);
        let j = s.job(&failures[0].job_id).await.unwrap();
        assert_eq!(j.status, JobStatus::Failed);
        assert_eq!(j.terminal_error.as_deref(), Some(daemonless_pending_error()));
        // A daemon arriving afterwards cannot resurrect or re-run it.
        let d = s.register_daemon(&reg("late")).await.unwrap();
        assert!(
            s.claim_job(&claim_for(&d, TimeDelta::seconds(90)))
                .await
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn timeout_detector_keeps_queued_jobs_for_eligible_fleets() {
        let s = InMemoryStore::new();
        // Wrong org and tag-mismatched daemons cannot claim the job, so
        // they cannot rescue it either: the queue is daemonless.
        s.register_daemon(&DaemonRegistration {
            organization_id: "org-2".into(),
            ..reg("wrong-org")
        })
        .await
        .unwrap();
        s.register_daemon(&DaemonRegistration {
            tags: tags(&[("region", "us")]),
            ..reg("wrong-tags")
        })
        .await
        .unwrap();
        s.enqueue_job(NewJob {
            tags: tags(&[("region", "eu")]),
            ..new_job()
        })
        .await
        .unwrap();
        age_open_job(&s, 0, TimeDelta::seconds(30));
        assert_eq!(
            s.reap_timed_out_jobs(Utc::now(), &timeouts(0, 10, 64))
                .await
                .unwrap()
                .len(),
            1
        );
        // An eligible daemon (right org and provisioner, tagset
        // containment, seen inside the window): a busy fleet queues, it
        // does not lose work — the job waits.
        s.enqueue_job(NewJob {
            tags: tags(&[("region", "eu")]),
            ..new_job()
        })
        .await
        .unwrap();
        age_open_job(&s, 1, TimeDelta::seconds(30));
        let d = s
            .register_daemon(&DaemonRegistration {
                tags: tags(&[("region", "eu"), ("arch", "arm")]),
                ..reg("worker")
            })
            .await
            .unwrap();
        assert!(
            s.reap_timed_out_jobs(Utc::now(), &timeouts(0, 10, 64))
                .await
                .unwrap()
                .is_empty()
        );
        // Stale contact (last seen before the pending window) stops
        // rescuing: the queue is daemonless again.
        s.inner
            .lock()
            .unwrap()
            .daemons
            .get_mut(&d.id)
            .unwrap()
            .last_seen_at = Utc::now() - TimeDelta::seconds(11);
        assert_eq!(
            s.reap_timed_out_jobs(Utc::now(), &timeouts(0, 10, 64))
                .await
                .unwrap()
                .len(),
            1
        );
    }

    #[tokio::test]
    async fn timeout_detector_batch_limit_bounds_each_pass() {
        let s = InMemoryStore::new();
        for _ in 0..5 {
            s.enqueue_job(new_job()).await.unwrap();
        }
        for i in 0..5 {
            age_open_job(&s, i, TimeDelta::seconds(11));
        }
        let first = s
            .reap_timed_out_jobs(Utc::now(), &timeouts(0, 10, 2))
            .await
            .unwrap();
        assert_eq!(first.len(), 2);
        let second = s
            .reap_timed_out_jobs(Utc::now(), &timeouts(0, 10, 2))
            .await
            .unwrap();
        assert_eq!(second.len(), 2);
        let third = s
            .reap_timed_out_jobs(Utc::now(), &timeouts(0, 10, 2))
            .await
            .unwrap();
        assert_eq!(third.len(), 1);
        assert!(
            s.reap_timed_out_jobs(Utc::now(), &timeouts(0, 10, 2))
                .await
                .unwrap()
                .is_empty()
        );
        // FIFO aging: the oldest queued jobs are the ones reaped first.
        let remaining: Vec<_> = {
            let inner = s.inner.lock().unwrap();
            inner
                .jobs
                .iter()
                .filter(|j| j.completed_at.is_none())
                .map(|j| j.seq)
                .collect()
        };
        assert_eq!(remaining, vec![5]);
    }

    #[tokio::test]
    async fn stale_sweep_marks_daemons_offline() {
        let s = InMemoryStore::new();
        let d1 = s.register_daemon(&reg("d1")).await.unwrap();
        s.register_daemon(&reg("d2")).await.unwrap();
        // Ten seconds after last contact: still fresh (90s stale window).
        let soon = s
            .inner
            .lock()
            .unwrap()
            .daemons
            .values()
            .next()
            .unwrap()
            .last_seen_at
            + TimeDelta::seconds(10);
        s.mark_stale_daemons_offline(soon, DEFAULT_STALE_INTERVAL)
            .await
            .unwrap();
        assert_eq!(s.daemon_status(&d1.id).await.unwrap(), DaemonStatus::Idle);
        // Two minutes after: offline.
        let late = soon + TimeDelta::seconds(110);
        s.mark_stale_daemons_offline(late, DEFAULT_STALE_INTERVAL)
            .await
            .unwrap();
        assert_eq!(
            s.daemon_status(&d1.id).await.unwrap(),
            DaemonStatus::Offline
        );
    }

    #[tokio::test]
    async fn cancel_watch_publishes_to_late_subscribers() {
        let s = InMemoryStore::new();
        let d = s.register_daemon(&reg("d1")).await.unwrap();
        s.enqueue_job(new_job()).await.unwrap();
        let claim = Claim {
            organization_id: "org-1".into(),
            provisioners: vec!["terraform".into()],
            tags: Tags::new(),
            daemon_id: d.id.clone(),
            lease_ttl: TimeDelta::seconds(90),
        };
        let job_id = s.claim_job(&claim).await.unwrap().unwrap().job_id;
        let mut rx = s.watch_canceled(&job_id);
        assert!(!*rx.borrow_and_update());
        s.cancel_job(&job_id).await.unwrap();
        rx.changed().await.unwrap();
        assert!(*rx.borrow_and_update());
        // Late subscriber observes the current value immediately.
        assert!(*s.watch_canceled(&job_id).borrow());
        // Terminal jobs refuse cancellation.
        let done = pb::CompletedJob {
            job_id: job_id.clone(),
            r#type: None,
        };
        s.complete_job(&done, &d.id).await.unwrap();
        assert!(matches!(
            s.cancel_job(&job_id).await,
            Err(StoreError::AlreadyCompleted)
        ));
    }

    #[tokio::test]
    async fn canceling_an_unclaimed_job_completes_it_without_a_daemon() {
        let s = InMemoryStore::new();
        let d = s.register_daemon(&reg("d1")).await.unwrap();
        let job_id = s.enqueue_job(new_job()).await.unwrap();

        s.cancel_job(&job_id).await.unwrap();
        let job = s.job(&job_id).await.unwrap();
        assert_eq!(job.status, JobStatus::Canceled);
        assert!(job.canceled_at.is_some());
        assert!(job.completed_at.is_some());

        // A canceled queue entry can never subsequently be claimed.
        let claim = Claim {
            organization_id: "org-1".into(),
            provisioners: vec!["terraform".into()],
            tags: Tags::new(),
            daemon_id: d.id,
            lease_ttl: TimeDelta::seconds(90),
        };
        assert!(s.claim_job(&claim).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn fail_undelivered_is_terminal_and_idempotent() {
        let s = InMemoryStore::new();
        let d = s.register_daemon(&reg("d1")).await.unwrap();
        s.enqueue_job(new_job()).await.unwrap();
        let claim = Claim {
            organization_id: "org-1".into(),
            provisioners: vec!["terraform".into()],
            tags: Tags::new(),
            daemon_id: d.id.clone(),
            lease_ttl: TimeDelta::seconds(90),
        };
        let job_id = s.claim_job(&claim).await.unwrap().unwrap().job_id;
        s.fail_undelivered(&job_id, &d.id).await.unwrap();
        s.fail_undelivered(&job_id, &d.id).await.unwrap();
        let j = s.job(&job_id).await.unwrap();
        assert_eq!(j.status, JobStatus::Failed);
        assert!(
            j.terminal_error
                .as_deref()
                .is_some_and(|e| e.contains("broken"))
        );
        let done = pb::CompletedJob {
            job_id,
            r#type: None,
        };
        assert!(matches!(
            s.complete_job(&done, &d.id).await,
            Err(StoreError::AlreadyCompleted)
        ));
    }

    #[tokio::test]
    async fn schema_persists_and_values_echo_redacted() {
        let s = InMemoryStore::new();
        let d = s.register_daemon(&reg("d1")).await.unwrap();
        s.enqueue_job(new_job()).await.unwrap();
        let claim = Claim {
            organization_id: "org-1".into(),
            provisioners: vec!["terraform".into()],
            tags: Tags::new(),
            daemon_id: d.id.clone(),
            lease_ttl: TimeDelta::seconds(90),
        };
        let job_id = s.claim_job(&claim).await.unwrap().unwrap().job_id;
        s.set_resolved_values(
            &job_id,
            vec![
                pb::VariableValue {
                    name: "region".into(),
                    value: "eu".into(),
                    sensitive: false,
                },
                pb::VariableValue {
                    name: "token".into(),
                    value: "sekret".into(),
                    sensitive: true,
                },
            ],
        );
        let vars = vec![pb::TemplateVariable {
            name: "region".into(),
            ..Default::default()
        }];
        let out = s
            .update_schema(
                &job_id,
                &d.id,
                &vars,
                b"readme!",
                &tags(&[("scope", "user")]),
            )
            .await
            .unwrap();
        assert!(!out.canceled);
        let plain: Vec<_> = out
            .variable_values
            .iter()
            .filter(|v| !v.sensitive)
            .collect();
        let sensitive: Vec<_> = out.variable_values.iter().filter(|v| v.sensitive).collect();
        assert_eq!(plain[0].value, "eu");
        assert_eq!(sensitive[0].value, "", "sensitive values never echo back");
        let j = s.job(&job_id).await.unwrap();
        assert_eq!(j.template_variables.len(), 1);
        assert_eq!(j.readme, b"readme!");
        assert_eq!(
            j.workspace_tags.get("scope").map(String::as_str),
            Some("user")
        );
    }

    #[tokio::test]
    async fn explicit_empty_values_validate_stored_required_schema() {
        let s = InMemoryStore::new();
        let d = s.register_daemon(&reg("d1")).await.unwrap();
        s.enqueue_job(new_job()).await.unwrap();
        let claim = Claim {
            organization_id: "org-1".into(),
            provisioners: vec!["terraform".into()],
            tags: Tags::new(),
            daemon_id: d.id.clone(),
            lease_ttl: TimeDelta::seconds(90),
        };
        let job_id = s.claim_job(&claim).await.unwrap().unwrap().job_id;
        let required = [pb::TemplateVariable {
            name: "region".into(),
            required: true,
            ..Default::default()
        }];
        s.update_schema(&job_id, &d.id, &required, &[], &Tags::new())
            .await
            .expect("schema-first exchange without values");
        s.set_resolved_values(&job_id, Vec::new());
        let error = s
            .update_schema(&job_id, &d.id, &[], &[], &Tags::new())
            .await
            .expect_err("an explicit empty submission must validate stored required variables");
        assert!(matches!(error, StoreError::RequiredVariables(message) if message == "region"));
    }

    #[tokio::test]
    async fn revoked_key_cannot_claim_a_queued_job() {
        let s = InMemoryStore::new();
        let d = s.register_daemon(&reg("d1")).await.unwrap();
        s.set_key(&d.key_id, false);
        let job_id = s.enqueue_job(new_job()).await.unwrap();
        let claim = Claim {
            organization_id: "org-1".into(),
            provisioners: vec!["terraform".into()],
            tags: Tags::new(),
            daemon_id: d.id,
            lease_ttl: TimeDelta::seconds(90),
        };

        assert!(matches!(
            s.claim_job(&claim).await,
            Err(StoreError::PermissionDenied(message)) if message.contains("revoked")
        ));
        assert_eq!(s.job(&job_id).await.unwrap().status, JobStatus::Queued);
    }

    #[tokio::test]
    async fn organization_resolution_is_pass_through_until_seeded() {
        let s = InMemoryStore::new();
        assert_eq!(
            s.resolve_organization_id("whatever")
                .await
                .unwrap()
                .as_deref(),
            Some("whatever")
        );
    }

    #[tokio::test]
    async fn seeded_organization_registry_resolves_names_and_ids() {
        let s = InMemoryStore::new();
        s.set_organizations(&[("Default", "11111111-1111-4111-8111-111111111111")]);
        let id = "11111111-1111-4111-8111-111111111111";
        assert_eq!(
            s.resolve_organization_id("default")
                .await
                .unwrap()
                .as_deref(),
            Some(id)
        );
        assert_eq!(
            s.resolve_organization_id("DEFAULT")
                .await
                .unwrap()
                .as_deref(),
            Some(id)
        );
        assert_eq!(
            s.resolve_organization_id(id).await.unwrap().as_deref(),
            Some(id)
        );
        assert_eq!(s.resolve_organization_id("ghost").await.unwrap(), None);
    }

    #[tokio::test]
    async fn unseeded_organization_registry_reports_unavailable() {
        let s = InMemoryStore::new();
        s.set_organizations(&[]);
        let error = s.resolve_organization_id("default").await.unwrap_err();
        assert!(matches!(error, StoreError::Unavailable(_)));
    }

    #[tokio::test]
    async fn files_roundtrip_and_key_existence() {
        let s = InMemoryStore::new();
        let sha = vec![1u8; 32];
        assert!(s.get_file(1, &sha).await.unwrap().is_none());
        s.put_file(1, &sha, b"tar".to_vec()).await.unwrap();
        assert_eq!(s.get_file(1, &sha).await.unwrap(), Some(b"tar".to_vec()));
        assert!(s.get_file(2, &sha).await.unwrap().is_none());
        assert!(
            s.key_exists("unknown-key").await,
            "unknown keys default to live"
        );
        s.set_key("revoked", false);
        assert!(!s.key_exists("revoked").await);
    }

    fn retention(window_days: i64, batch: i64) -> DaemonRetention {
        DaemonRetention {
            window: TimeDelta::days(window_days),
            batch_limit: batch,
        }
    }

    /// Age a daemon's liveness clock into the past and force it offline:
    /// the retention pass runs on the real clock, so tests move rows back
    /// instead of sleeping for days.
    fn age_offline(s: &InMemoryStore, id: &str, age: TimeDelta) {
        s.age_daemon(id, DaemonStatus::Offline, Utc::now() - age);
    }

    fn claim_from(daemon_id: &str) -> Claim {
        Claim {
            organization_id: "org-1".into(),
            provisioners: vec!["terraform".into()],
            tags: Tags::new(),
            daemon_id: daemon_id.into(),
            lease_ttl: TimeDelta::seconds(3600),
        }
    }

    #[tokio::test]
    async fn retention_reclaims_aged_offline_rows_and_spares_the_rest() {
        let s = InMemoryStore::new();
        let ancient = s.register_daemon(&reg("ancient")).await.unwrap();
        let recent = s.register_daemon(&reg("recent")).await.unwrap();
        let online = s.register_daemon(&reg("online")).await.unwrap();
        age_offline(&s, &ancient.id, TimeDelta::days(30));
        age_offline(&s, &recent.id, TimeDelta::days(1));

        let report = s
            .prune_offline_daemons(Utc::now(), &retention(7, 16))
            .await
            .unwrap();
        assert_eq!(report.scanned, 1);
        assert_eq!(report.purged, 1);

        let names: Vec<String> = s.daemons().into_iter().map(|d| d.name).collect();
        assert!(
            !names.contains(&"ancient".to_string()),
            "offline past the window with no open job: reclaimed"
        );
        assert!(
            names.contains(&"recent".to_string()),
            "offline inside the window keeps its row and its name"
        );
        assert!(names.contains(&"online".to_string()));
        assert_eq!(
            s.daemon_status(&recent.id).await.unwrap(),
            DaemonStatus::Offline,
            "the pass never mutates surviving rows"
        );
        assert_eq!(s.daemon_status(&online.id).await.unwrap(), DaemonStatus::Idle);
    }

    #[tokio::test]
    async fn retention_spares_offline_rows_owed_an_incomplete_job() {
        let s = InMemoryStore::new();
        let busy = s.register_daemon(&reg("busy")).await.unwrap();
        s.enqueue_job(new_job()).await.unwrap();
        let job_id = s
            .claim_job(&claim_from(&busy.id))
            .await
            .unwrap()
            .expect("claim")
            .job_id;
        age_offline(&s, &busy.id, TimeDelta::days(30));

        let report = s
            .prune_offline_daemons(Utc::now(), &retention(7, 16))
            .await
            .unwrap();
        assert_eq!(report, DaemonRetentionReport::default());
        assert!(
            s.daemons().iter().any(|d| d.id == busy.id),
            "an incomplete job still owned by the row keeps it alive"
        );
        assert_eq!(s.job(&job_id).await.unwrap().status, JobStatus::Running);

        // Terminalize the job and the very same pass reclaims the row.
        s.fail_job(
            &pb::FailedJob {
                job_id: job_id.clone(),
                ..Default::default()
            },
            &busy.id,
        )
        .await
        .unwrap();
        let report = s
            .prune_offline_daemons(Utc::now(), &retention(7, 16))
            .await
            .unwrap();
        assert_eq!(report.purged, 1);
        assert!(!s.daemons().iter().any(|d| d.id == busy.id));
    }

    #[tokio::test]
    async fn retention_is_batch_bounded_and_converges_oldest_first() {
        let s = InMemoryStore::new();
        let oldest = s.register_daemon(&reg("oldest")).await.unwrap();
        let middle = s.register_daemon(&reg("middle")).await.unwrap();
        let newest = s.register_daemon(&reg("newest")).await.unwrap();
        age_offline(&s, &oldest.id, TimeDelta::days(30));
        age_offline(&s, &middle.id, TimeDelta::days(20));
        age_offline(&s, &newest.id, TimeDelta::days(10));

        let report = s.prune_offline_daemons(Utc::now(), &retention(7, 2)).await.unwrap();
        assert_eq!(report.scanned, 2, "one pass never claims more than the bound");
        assert_eq!(report.purged, 2);
        let names: Vec<String> = s.daemons().into_iter().map(|d| d.name).collect();
        assert!(!names.contains(&"oldest".to_string()));
        assert!(!names.contains(&"middle".to_string()));
        assert!(
            names.contains(&"newest".to_string()),
            "the bound leaves the least ancient candidate for the next pass"
        );

        let report = s.prune_offline_daemons(Utc::now(), &retention(7, 2)).await.unwrap();
        assert_eq!((report.scanned, report.purged), (1, 1));
        assert!(s.daemons().is_empty());
    }

    #[tokio::test]
    async fn retention_disabled_never_deletes_however_ancient() {
        let s = InMemoryStore::new();
        let ancient = s.register_daemon(&reg("ancient")).await.unwrap();
        age_offline(&s, &ancient.id, TimeDelta::days(365));
        for disabled in [
            DaemonRetention::DISABLED,
            retention(0, 16),
            retention(-1, 16),
            retention(30, 0),
            retention(7, -1),
        ] {
            let report = s.prune_offline_daemons(Utc::now(), &disabled).await.unwrap();
            assert_eq!(report, DaemonRetentionReport::default());
            assert!(
                s.daemons().iter().any(|d| d.id == ancient.id),
                "a disabled pass never deletes"
            );
        }
    }

    #[tokio::test]
    async fn retention_frees_the_daemon_name_for_a_replacement_under_another_key() {
        let s = InMemoryStore::new();
        let first = s.register_daemon(&reg("ci-box")).await.unwrap();
        age_offline(&s, &first.id, TimeDelta::days(30));

        // While the row lives the name is bound: another key is refused.
        let takeover = DaemonRegistration {
            key_id: "key-2".into(),
            ..reg("ci-box")
        };
        assert!(matches!(
            s.register_daemon(&takeover).await,
            Err(StoreError::PermissionDenied(_))
        ));

        s.prune_offline_daemons(Utc::now(), &retention(7, 16))
            .await
            .unwrap();

        // Purging the row frees (organization, name): the replacement binds it.
        let replacement = s
            .register_daemon(&takeover)
            .await
            .expect("the purged name is free again");
        assert_ne!(replacement.id, first.id, "a replacement is a fresh row");
        assert_eq!(replacement.status, DaemonStatus::Idle);
    }

    #[tokio::test]
    async fn retention_preserves_historical_job_rows() {
        let s = InMemoryStore::new();
        let worker = s.register_daemon(&reg("worker")).await.unwrap();
        s.enqueue_job(new_job()).await.unwrap();
        let job_id = s
            .claim_job(&claim_from(&worker.id))
            .await
            .unwrap()
            .expect("claim")
            .job_id;
        s.complete_job(
            &pb::CompletedJob {
                job_id: job_id.clone(),
                r#type: None,
            },
            &worker.id,
        )
        .await
        .unwrap();
        age_offline(&s, &worker.id, TimeDelta::days(30));

        let report = s
            .prune_offline_daemons(Utc::now(), &retention(7, 16))
            .await
            .unwrap();
        assert_eq!(report.purged, 1);
        // Queue history outlives the daemon row: the record survives the
        // purge and still attributes to the (now gone) worker.
        let job = s.job(&job_id).await.expect("history survives the purge");
        assert_eq!(job.status, JobStatus::Succeeded);
        assert_eq!(job.lease_owner.as_deref(), Some(worker.id.as_str()));
    }
}
