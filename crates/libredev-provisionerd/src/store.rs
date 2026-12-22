//! Job, daemon, and file state behind the provisioner-daemon gRPC service.
//!
//! The service talks to storage through [`DbStore`]. [`PgStore`] persists
//! the same state in Postgres, while [`InMemoryStore`] implements the
//! claim/lease/terminal semantics for unit tests:
//! human-before-automation then FIFO claim order, tagset containment,
//! lease ownership on every mutating call, the 1 MiB per-job log cap with
//! the single overflow warning line, double-completion rejection, and the
//! crash reaper (expired lease + offline daemon => terminal failure, never
//! requeue; spec 06 "Job queue semantics").

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::{Arc, Mutex, MutexGuard};

use async_trait::async_trait;
use chrono::{DateTime, TimeDelta, Utc};
use libredev_proto::provisioner::v1 as pb;
use prost::Message as _;
use tokio::sync::{broadcast, watch};

use crate::tags::Tags;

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
#[async_trait]
impl DbStore for InMemoryStore {
    async fn enqueue_job(&self, job: NewJob) -> StoreResult<String> {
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
            .ok_or_else(|| StoreError::PermissionDenied("daemon is not registered".into()))?;
        let claim_provisioners: BTreeSet<_> = claim.provisioners.iter().collect();
        let daemon_provisioners: BTreeSet<_> = daemon.provisioners.iter().collect();
        if daemon.organization_id != claim.organization_id
            || daemon.tags != claim.tags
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
                    && j.organization_id == claim.organization_id
                    && claim.provisioners.contains(&j.provisioner)
                    && crate::tags::tagset_contains(&claim.tags, &j.tags)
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
        job.canceled_at = Some(Utc::now());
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
            d.tags.clone_from(&reg.tags);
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
                tags: reg.tags.clone(),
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
}
