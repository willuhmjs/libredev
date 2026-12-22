use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, TimeDelta, Utc};
use libredev_proto::provisioner::v1 as pb;
use prost::Message;
use serde_json::{Value, json};
use sqlx::postgres::PgListener;
use sqlx::{AssertSqlSafe, FromRow, PgConnection, PgPool, Postgres, Transaction};
use tokio::sync::{broadcast, watch};
use tracing::warn;
use uuid::Uuid;

use super::{
    Claim, DaemonInfo, DaemonRegistration, DaemonStatus, DbStore, Initiator, JobClaim, JobKind,
    JobRecord, JobStatus, LOG_CAP_BYTES, LOG_OVERFLOW_LINE, NewJob, StoreError, StoreResult,
    UpdateOutcome, dead_daemon_error, missing_required_variables, redacted,
};
use crate::tags::Tags;

pub const JOB_POSTED_CHANNEL: &str = "provisioner_job_posted";
pub const JOB_LOG_CHANNEL: &str = "provisioner_job_log";
pub const JOB_CANCELED_CHANNEL: &str = "provisioner_job_canceled";
const NOTIFY_CHANNELS: &[&str] = &[JOB_POSTED_CHANNEL, JOB_LOG_CHANNEL, JOB_CANCELED_CHANNEL];
const MODULE_ARCHIVE_MIMETYPE: &str = "application/vnd.libredev.module-archive";

const JOB_COLUMNS: &str = "
    id, organization_id, initiator_id, initiator_kind, initiator_name,
    job_type::text AS job_type, provisioner::text AS provisioner, tags,
    template_source_archive, payload, created_at, queue_seq, started_at,
    worker_id, lease_owner_token, lease_expires_at, lease_ttl_ms,
    canceled_at, completed_at, status::text AS status, log_bytes,
    logs_overflowed, template_variables, readme, workspace_tags,
    resolved_values, resolved_values_set, error, error_code, terminal_payload
";
const DAEMON_COLUMNS: &str = "
    id, organization_id, key_id, name, provisioners::text[] AS provisioners,
    tags, api_version, version AS build_version, status,
    COALESCE(last_seen_at, created_at) AS last_seen_at
";

impl From<sqlx::Error> for StoreError {
    fn from(error: sqlx::Error) -> Self {
        Self::Other(error.to_string())
    }
}

impl From<serde_json::Error> for StoreError {
    fn from(error: serde_json::Error) -> Self {
        Self::Other(error.to_string())
    }
}

struct Events {
    wake_tx: broadcast::Sender<u64>,
    cancel_tx: broadcast::Sender<String>,
    listener: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl Drop for Events {
    fn drop(&mut self) {
        if let Some(handle) = self.listener.lock().expect("listener lock").take() {
            handle.abort();
        }
    }
}

/// Postgres-backed [`DbStore`]. Mutations that read and write related rows use
/// explicit transactions; claims lock one candidate with `FOR UPDATE SKIP
/// LOCKED`, and all lease-owner mutations lock the job row before checking it.
pub struct PgStore {
    pool: PgPool,
    events: Arc<Events>,
}

impl PgStore {
    /// Construct a store and establish its LISTEN subscription before
    /// returning, so an enqueue immediately after construction cannot miss the
    /// corresponding wakeup. The listener uses one additional pool connection.
    pub async fn new(pool: PgPool) -> StoreResult<Self> {
        let mut listener = PgListener::connect_with(&pool).await?;
        listener.listen_all(NOTIFY_CHANNELS.iter().copied()).await?;
        let (wake_tx, _) = broadcast::channel(256);
        let (cancel_tx, _) = broadcast::channel(256);
        let events = Arc::new(Events {
            wake_tx,
            cancel_tx,
            listener: Mutex::new(None),
        });
        let task_events = Arc::downgrade(&events);
        let handle = tokio::spawn(async move {
            loop {
                match listener.recv().await {
                    Ok(notification) => {
                        let Some(task_events) = task_events.upgrade() else {
                            break;
                        };
                        let payload = serde_json::from_str::<Value>(notification.payload())
                            .unwrap_or(Value::Null);
                        match notification.channel() {
                            JOB_CANCELED_CHANNEL => {
                                if let Some(job_id) = payload.get("job_id").and_then(Value::as_str)
                                {
                                    let _ = task_events.cancel_tx.send(job_id.to_string());
                                }
                                let _ = task_events.wake_tx.send(1);
                            }
                            JOB_POSTED_CHANNEL | JOB_LOG_CHANNEL => {
                                let _ = task_events.wake_tx.send(1);
                            }
                            channel => {
                                warn!(channel, "ignoring unknown provisioner notification");
                            }
                        }
                    }
                    Err(error) => {
                        warn!(%error, "provisioner notification listener disconnected");
                        tokio::time::sleep(Duration::from_millis(100)).await;
                    }
                }
            }
        });
        *events.listener.lock().expect("listener lock") = Some(handle);
        Ok(Self { pool, events })
    }

    #[must_use]
    pub fn pool(&self) -> &PgPool {
        &self.pool
    }

    fn parse_uuid(value: &str, field: &str) -> StoreResult<Uuid> {
        Uuid::parse_str(value)
            .map_err(|error| StoreError::Other(format!("invalid {field} UUID {value:?}: {error}")))
    }

    async fn notify(conn: &mut PgConnection, channel: &str, payload: Value) -> StoreResult<()> {
        sqlx::query("SELECT pg_notify($1, $2)")
            .bind(channel)
            .bind(payload.to_string())
            .execute(conn)
            .await?;
        Ok(())
    }

    async fn lock_job(conn: &mut PgConnection, job_id: &str) -> StoreResult<JobRow> {
        let id = Self::parse_uuid(job_id, "job_id")?;
        let sql = format!("SELECT {JOB_COLUMNS} FROM provisioner_jobs WHERE id = $1 FOR UPDATE");
        sqlx::query_as::<_, JobRow>(AssertSqlSafe(sql))
            .bind(id)
            .fetch_optional(&mut *conn)
            .await?
            .ok_or_else(|| StoreError::NotFound(job_id.to_string()))
    }

    async fn lock_owned_job(
        conn: &mut PgConnection,
        job_id: &str,
        daemon_id: &str,
    ) -> StoreResult<JobRow> {
        let row = Self::lock_job(conn, job_id).await?;
        if row.completed_at.is_some() {
            return Err(StoreError::AlreadyCompleted);
        }
        let daemon_uuid = Self::parse_uuid(daemon_id, "daemon_id")?;
        if row.worker_id != Some(daemon_uuid) || row.lease_owner_token != daemon_id {
            return Err(StoreError::NotOwner);
        }
        Ok(row)
    }

    async fn key_is_live(
        conn: &mut PgConnection,
        key_id: &str,
        for_claim: bool,
    ) -> StoreResult<bool> {
        if key_id.starts_with("psk:") || key_id.starts_with("session:") {
            return Ok(true);
        }
        let key_uuid = Self::parse_uuid(key_id, "key_id")?;
        let sql = if for_claim {
            "SELECT id FROM provisioner_keys WHERE id = $1 FOR KEY SHARE"
        } else {
            "SELECT id FROM provisioner_keys WHERE id = $1"
        };
        Ok(sqlx::query(sql)
            .bind(key_uuid)
            .fetch_optional(&mut *conn)
            .await?
            .is_some())
    }

    fn decode_job(row: JobRow) -> StoreResult<JobRecord> {
        let initiator = match row.initiator_kind.as_str() {
            "human" => Initiator::Human,
            "automation" => Initiator::Automation,
            other => {
                return Err(StoreError::Other(format!(
                    "unknown initiator kind {other:?}"
                )));
            }
        };
        let kind = job_kind(&row.job_type)?;
        let status = match row.status.as_str() {
            "pending" => JobStatus::Queued,
            "running" | "canceling" => JobStatus::Running,
            "succeeded" => JobStatus::Succeeded,
            "failed" => JobStatus::Failed,
            "canceled" => JobStatus::Canceled,
            other => {
                return Err(StoreError::Other(format!("unknown job status {other:?}")));
            }
        };
        Ok(JobRecord {
            id: row.id.to_string(),
            organization_id: row.organization_id.to_string(),
            kind,
            initiator,
            initiator_id: row.initiator_id.to_string(),
            provisioner: row.provisioner,
            tags: serde_json::from_value(row.tags)?,
            user_name: row.initiator_name,
            template_source_archive: row.template_source_archive,
            payload: row.payload,
            created_at: row.created_at,
            seq: u64::try_from(row.queue_seq).map_err(|error| {
                StoreError::Other(format!("invalid job queue sequence: {error}"))
            })?,
            started_at: row.started_at,
            lease_owner: (!row.lease_owner_token.is_empty()).then_some(row.lease_owner_token),
            lease_expires_at: row.lease_expires_at,
            lease_ttl: TimeDelta::milliseconds(row.lease_ttl_ms),
            canceled_at: row.canceled_at,
            completed_at: row.completed_at,
            status,
            logs: Vec::new(),
            log_bytes: usize::try_from(row.log_bytes).map_err(|error| {
                StoreError::Other(format!("invalid job log byte count: {error}"))
            })?,
            logs_overflowed: row.logs_overflowed,
            template_variables: decode_messages(&row.template_variables)?,
            readme: row.readme,
            workspace_tags: serde_json::from_value(row.workspace_tags)?,
            resolved_values: decode_messages(&row.resolved_values)?,
            resolved_values_set: row.resolved_values_set,
            terminal_error: (!row.error.is_empty()).then_some(row.error),
            terminal_error_code: (!row.error_code.is_empty()).then_some(row.error_code),
            terminal_payload: row.terminal_payload,
        })
    }

    fn decode_daemon(row: DaemonRow) -> StoreResult<DaemonInfo> {
        Ok(DaemonInfo {
            id: row.id.to_string(),
            organization_id: row.organization_id.to_string(),
            key_id: row.key_id,
            name: row.name,
            provisioners: row.provisioners,
            tags: serde_json::from_value(row.tags)?,
            api_version: row.api_version,
            build_version: row.build_version,
            status: daemon_status(&row.status)?,
            last_seen_at: row.last_seen_at,
        })
    }
}

#[derive(Debug, FromRow)]
struct JobRow {
    id: Uuid,
    organization_id: Uuid,
    initiator_id: Uuid,
    initiator_kind: String,
    initiator_name: String,
    job_type: String,
    provisioner: String,
    tags: Value,
    template_source_archive: Vec<u8>,
    payload: Vec<u8>,
    created_at: DateTime<Utc>,
    queue_seq: i64,
    started_at: Option<DateTime<Utc>>,
    worker_id: Option<Uuid>,
    lease_owner_token: String,
    lease_expires_at: Option<DateTime<Utc>>,
    lease_ttl_ms: i64,
    canceled_at: Option<DateTime<Utc>>,
    completed_at: Option<DateTime<Utc>>,
    status: String,
    log_bytes: i64,
    logs_overflowed: bool,
    template_variables: Vec<u8>,
    readme: Vec<u8>,
    workspace_tags: Value,
    resolved_values: Vec<u8>,
    resolved_values_set: bool,
    error: String,
    error_code: String,
    terminal_payload: Vec<u8>,
}

#[derive(Debug, FromRow)]
struct DaemonRow {
    id: Uuid,
    organization_id: Uuid,
    key_id: String,
    name: String,
    provisioners: Vec<String>,
    tags: Value,
    api_version: String,
    build_version: String,
    status: String,
    last_seen_at: DateTime<Utc>,
}

fn job_kind(value: &str) -> StoreResult<JobKind> {
    match value {
        "workspace_build" => Ok(JobKind::WorkspaceBuild),
        "template_version_import" => Ok(JobKind::TemplateImport),
        "template_version_dry_run" => Ok(JobKind::TemplateDryRun),
        other => Err(StoreError::Other(format!("unknown job type {other:?}"))),
    }
}

fn job_type(kind: JobKind) -> StoreResult<&'static str> {
    match kind {
        JobKind::WorkspaceBuild => Ok("workspace_build"),
        JobKind::TemplateImport => Ok("template_version_import"),
        JobKind::TemplateDryRun => Ok("template_version_dry_run"),
        JobKind::Unknown => Err(StoreError::Other(
            "cannot enqueue an unknown job kind".into(),
        )),
    }
}

fn daemon_status(value: &str) -> StoreResult<DaemonStatus> {
    match value {
        "offline" => Ok(DaemonStatus::Offline),
        "idle" => Ok(DaemonStatus::Idle),
        "busy" => Ok(DaemonStatus::Busy),
        other => Err(StoreError::Other(format!(
            "unknown daemon status {other:?}"
        ))),
    }
}

fn daemon_status_name(status: DaemonStatus) -> &'static str {
    match status {
        DaemonStatus::Offline => "offline",
        DaemonStatus::Idle => "idle",
        DaemonStatus::Busy => "busy",
    }
}

fn encode_messages<T: Message>(messages: &[T]) -> Vec<u8> {
    let mut encoded = Vec::new();
    for message in messages {
        let bytes = message.encode_to_vec();
        let len = u32::try_from(bytes.len()).expect("prost message exceeds u32");
        encoded.extend_from_slice(&len.to_be_bytes());
        encoded.extend_from_slice(&bytes);
    }
    encoded
}

fn decode_messages<T: Message + Default>(mut bytes: &[u8]) -> StoreResult<Vec<T>> {
    let mut messages = Vec::new();
    while !bytes.is_empty() {
        if bytes.len() < 4 {
            return Err(StoreError::Other("truncated prost message length".into()));
        }
        let len = u32::from_be_bytes(bytes[..4].try_into().expect("four bytes")) as usize;
        bytes = &bytes[4..];
        if bytes.len() < len {
            return Err(StoreError::Other("truncated prost message".into()));
        }
        let message = T::decode(&bytes[..len])
            .map_err(|error| StoreError::Other(format!("invalid stored prost message: {error}")))?;
        messages.push(message);
        bytes = &bytes[len..];
    }
    Ok(messages)
}

fn log_level(level: i32) -> &'static str {
    match pb::LogLevel::try_from(level).unwrap_or(pb::LogLevel::Unspecified) {
        pb::LogLevel::Trace => "trace",
        pb::LogLevel::Debug => "debug",
        pb::LogLevel::Info => "info",
        pb::LogLevel::Warn => "warn",
        pb::LogLevel::Error => "error",
        pb::LogLevel::Unspecified => "info",
    }
}

fn proto_log_level(level: &str) -> i32 {
    match level {
        "trace" => pb::LogLevel::Trace as i32,
        "debug" => pb::LogLevel::Debug as i32,
        "warn" => pb::LogLevel::Warn as i32,
        "error" => pb::LogLevel::Error as i32,
        _ => pb::LogLevel::Info as i32,
    }
}

fn log_source(source: i32) -> &'static str {
    match pb::LogSource::try_from(source).unwrap_or(pb::LogSource::Unspecified) {
        pb::LogSource::ProvisionerDaemon => "provisioner_daemon",
        pb::LogSource::Provisioner => "provisioner",
        pb::LogSource::Unspecified => "unspecified",
    }
}

fn proto_log_source(source: &str) -> i32 {
    match source {
        "provisioner_daemon" => pb::LogSource::ProvisionerDaemon as i32,
        "provisioner" => pb::LogSource::Provisioner as i32,
        _ => pb::LogSource::Unspecified as i32,
    }
}

fn file_mimetype(kind: i32) -> StoreResult<&'static str> {
    if kind == pb::FileKind::ModuleArchive as i32 {
        Ok(MODULE_ARCHIVE_MIMETYPE)
    } else {
        Err(StoreError::Other(format!("unsupported file kind {kind}")))
    }
}

fn outcome(row: &JobRow) -> StoreResult<UpdateOutcome> {
    let values: Vec<pb::VariableValue> = decode_messages(&row.resolved_values)?;
    Ok(UpdateOutcome {
        logs_overflowed: row.logs_overflowed,
        canceled: row.canceled_at.is_some(),
        variable_values: redacted(&values),
    })
}

async fn commit_with_log_notification(
    mut tx: Transaction<'_, Postgres>,
    job_id: &str,
    created_after: i64,
    end_of_logs: bool,
) -> StoreResult<()> {
    PgStore::notify(
        &mut tx,
        JOB_LOG_CHANNEL,
        json!({"job_id": job_id, "created_after": created_after, "end_of_logs": end_of_logs}),
    )
    .await?;
    tx.commit().await?;
    Ok(())
}

#[async_trait]
impl DbStore for PgStore {
    async fn enqueue_job(&self, job: NewJob) -> StoreResult<String> {
        let organization_id = Self::parse_uuid(&job.organization_id, "organization_id")?;
        let initiator_id = Self::parse_uuid(&job.initiator_id, "initiator_id")?;
        let kind = job_type(job.kind)?;
        let tags = serde_json::to_value(&job.tags)?;
        let initiator_kind = match job.initiator {
            Initiator::Human => "human",
            Initiator::Automation => "automation",
        };
        let mut tx = self.pool.begin().await?;
        let id: Uuid = sqlx::query_scalar(
            "INSERT INTO provisioner_jobs (
                 organization_id, initiator_id, initiator_kind, initiator_name,
                 job_type, provisioner, tags, input, template_source_archive, payload
             ) VALUES ($1, $2, $3, $4, $5::provisioner_job_type,
                       $6::provisioner_type, $7, '{}'::jsonb, $8, $9)
             RETURNING id",
        )
        .bind(organization_id)
        .bind(initiator_id)
        .bind(initiator_kind)
        .bind(&job.user_name)
        .bind(kind)
        .bind(&job.provisioner)
        .bind(&tags)
        .bind(&job.template_source_archive)
        .bind(&job.payload)
        .fetch_one(&mut *tx)
        .await?;
        Self::notify(
            &mut tx,
            JOB_POSTED_CHANNEL,
            json!({
                "job_id": id,
                "organization_id": organization_id,
                "provisioner": job.provisioner,
                "tags": tags,
            }),
        )
        .await?;
        tx.commit().await?;
        Ok(id.to_string())
    }

    async fn claim_job(&self, claim: &Claim) -> StoreResult<Option<JobClaim>> {
        let organization_id = Self::parse_uuid(&claim.organization_id, "organization_id")?;
        let daemon_uuid = Self::parse_uuid(&claim.daemon_id, "daemon_id")?;
        let mut tx = self.pool.begin().await?;
        let daemon_sql =
            format!("SELECT {DAEMON_COLUMNS} FROM provisioners WHERE id = $1 FOR UPDATE");
        let daemon = sqlx::query_as::<_, DaemonRow>(AssertSqlSafe(daemon_sql))
            .bind(daemon_uuid)
            .fetch_optional(&mut *tx)
            .await?
            .ok_or_else(|| StoreError::PermissionDenied("daemon is not registered".into()))?;
        let daemon = Self::decode_daemon(daemon)?;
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
        if !Self::key_is_live(&mut tx, &daemon.key_id, true).await? {
            return Err(StoreError::PermissionDenied(
                "provisioner key has been revoked".into(),
            ));
        }
        let active = sqlx::query(
            "SELECT 1 FROM provisioner_jobs WHERE worker_id = $1 AND completed_at IS NULL LIMIT 1",
        )
        .bind(daemon_uuid)
        .fetch_optional(&mut *tx)
        .await?;
        if active.is_some() {
            tx.commit().await?;
            return Ok(None);
        }

        let tags = serde_json::to_value(&claim.tags)?;
        let lease_ttl_ms = claim.lease_ttl.num_milliseconds();
        if lease_ttl_ms <= 0 {
            return Err(StoreError::Other("lease TTL must be positive".into()));
        }
        // jsonb containment (`tags <@ $3`) reads "every key/value pair on the
        // left also appears on the right", so a job enqueued with an empty
        // tag set (`'{}'`, what the server writes for organization-scoped
        // work) is vacuously contained by any daemon tag set, while a job
        // with tags only claimable by daemons that carry those tags.
        let sql = format!(
            "WITH candidate AS (
                 SELECT id FROM provisioner_jobs
                 WHERE started_at IS NULL AND completed_at IS NULL
                   AND organization_id = $1
                   AND provisioner::text = ANY($2)
                   AND tags <@ $3
                 ORDER BY (initiator_kind = 'automation'), created_at, queue_seq
                 FOR UPDATE SKIP LOCKED
                 LIMIT 1
             )
             UPDATE provisioner_jobs
             SET started_at = now(), worker_id = $4, lease_owner_token = $5,
                 lease_expires_at = now() + ($6 * interval '1 millisecond'),
                 lease_ttl_ms = $6, updated_at = now()
             WHERE id IN (SELECT id FROM candidate)
             RETURNING {JOB_COLUMNS}"
        );
        let row = sqlx::query_as::<_, JobRow>(AssertSqlSafe(sql))
            .bind(organization_id)
            .bind(&claim.provisioners)
            .bind(tags)
            .bind(daemon_uuid)
            .bind(&claim.daemon_id)
            .bind(lease_ttl_ms)
            .fetch_optional(&mut *tx)
            .await?;
        tx.commit().await?;
        row.map(|row| {
            Ok(JobClaim {
                job_id: row.id.to_string(),
                kind: job_kind(&row.job_type)?,
                created_at_ms: row.created_at.timestamp_millis(),
                provisioner: row.provisioner,
                user_name: row.initiator_name,
                template_source_archive: row.template_source_archive,
                payload: row.payload,
            })
        })
        .transpose()
    }

    async fn fail_undelivered(&self, job_id: &str, daemon_id: &str) -> StoreResult<()> {
        let mut tx = self.pool.begin().await?;
        let row = Self::lock_job(&mut tx, job_id).await?;
        if row.completed_at.is_some() {
            tx.commit().await?;
            return Ok(());
        }
        let daemon_uuid = Self::parse_uuid(daemon_id, "daemon_id")?;
        if row.worker_id != Some(daemon_uuid) || row.lease_owner_token != daemon_id {
            return Err(StoreError::NotOwner);
        }
        let daemon_name: String = sqlx::query_scalar("SELECT name FROM provisioners WHERE id = $1")
            .bind(daemon_uuid)
            .fetch_one(&mut *tx)
            .await?;
        let error = format!("connection to provisioner daemon {daemon_name} broken");
        sqlx::query(
            "UPDATE provisioner_jobs
             SET completed_at = now(), error = $2, error_code = '', updated_at = now()
             WHERE id = $1",
        )
        .bind(row.id)
        .bind(error)
        .execute(&mut *tx)
        .await?;
        commit_with_log_notification(tx, job_id, 0, true).await
    }

    async fn append_logs(
        &self,
        job_id: &str,
        daemon_id: &str,
        logs: &[pb::Log],
    ) -> StoreResult<UpdateOutcome> {
        let mut tx = self.pool.begin().await?;
        let row = Self::lock_owned_job(&mut tx, job_id, daemon_id).await?;
        let mut log_bytes = usize::try_from(row.log_bytes)
            .map_err(|error| StoreError::Other(format!("invalid log byte count: {error}")))?;
        let mut overflowed = row.logs_overflowed;
        let mut accepted = Vec::new();
        let mut overflow_stage = None;
        for log in logs {
            if overflowed {
                continue;
            }
            if log_bytes.saturating_add(log.output.len()) > LOG_CAP_BYTES {
                overflowed = true;
                overflow_stage = Some(log.stage.clone());
                continue;
            }
            log_bytes += log.output.len();
            accepted.push(log.clone());
        }
        sqlx::query(
            "UPDATE provisioner_jobs
             SET log_bytes = $2, logs_overflowed = $3,
                 lease_expires_at = now() + (lease_ttl_ms * interval '1 millisecond'),
                 updated_at = now()
             WHERE id = $1",
        )
        .bind(row.id)
        .bind(i64::try_from(log_bytes).map_err(|error| StoreError::Other(error.to_string()))?)
        .bind(overflowed)
        .execute(&mut *tx)
        .await?;
        for log in &accepted {
            insert_log(&mut tx, row.id, log).await?;
        }
        if let Some(stage) = overflow_stage {
            insert_log(
                &mut tx,
                row.id,
                &pb::Log {
                    source: pb::LogSource::ProvisionerDaemon as i32,
                    level: pb::LogLevel::Warn as i32,
                    created_at_ms: Utc::now().timestamp_millis(),
                    stage,
                    output: LOG_OVERFLOW_LINE.to_string(),
                },
            )
            .await?;
        }
        let created_after: i64 = sqlx::query_scalar(
            "SELECT COALESCE(MAX(id), 0) FROM provisioner_job_logs WHERE job_id = $1",
        )
        .bind(row.id)
        .fetch_one(&mut *tx)
        .await?;
        let mut updated = row;
        updated.log_bytes =
            i64::try_from(log_bytes).map_err(|error| StoreError::Other(error.to_string()))?;
        updated.logs_overflowed = overflowed;
        let outcome = outcome(&updated)?;
        if !accepted.is_empty() || overflowed {
            commit_with_log_notification(tx, job_id, created_after, false).await?;
        } else {
            tx.commit().await?;
        }
        Ok(outcome)
    }

    async fn update_schema(
        &self,
        job_id: &str,
        daemon_id: &str,
        variables: &[pb::TemplateVariable],
        readme: &[u8],
        workspace_tags: &Tags,
    ) -> StoreResult<UpdateOutcome> {
        let mut tx = self.pool.begin().await?;
        let row = Self::lock_owned_job(&mut tx, job_id, daemon_id).await?;
        let mut all_variables: Vec<pb::TemplateVariable> =
            decode_messages(&row.template_variables)?;
        if !variables.is_empty() {
            all_variables = variables.to_vec();
        }
        let mut all_readme = row.readme.clone();
        if !readme.is_empty() {
            all_readme = readme.to_vec();
        }
        let mut all_tags: Tags = serde_json::from_value(row.workspace_tags.clone())?;
        if !workspace_tags.is_empty() {
            all_tags = workspace_tags.clone();
        }
        let resolved: Vec<pb::VariableValue> = decode_messages(&row.resolved_values)?;
        let missing = missing_required_variables(
            &all_variables,
            row.resolved_values_set.then_some(resolved.as_slice()),
        );
        let tags = serde_json::to_value(&all_tags)?;
        if missing.is_empty() {
            sqlx::query(
                "UPDATE provisioner_jobs
                 SET template_variables = $2, readme = $3, workspace_tags = $4,
                     lease_expires_at = now() + (lease_ttl_ms * interval '1 millisecond'),
                     updated_at = now()
                 WHERE id = $1",
            )
            .bind(row.id)
            .bind(encode_messages(&all_variables))
            .bind(&all_readme)
            .bind(tags)
            .execute(&mut *tx)
            .await?;
            let mut updated = row;
            updated.template_variables = encode_messages(&all_variables);
            updated.readme = all_readme;
            updated.workspace_tags = serde_json::to_value(&all_tags)?;
            let outcome = outcome(&updated)?;
            tx.commit().await?;
            return Ok(outcome);
        }

        let message = missing.join(", ");
        let error = format!("missing required template variables: {message}");
        let failed = pb::FailedJob {
            job_id: job_id.to_string(),
            error: error.clone(),
            error_code: super::error_codes::REQUIRED_TEMPLATE_VARIABLES.to_string(),
            r#type: None,
        };
        sqlx::query(
            "UPDATE provisioner_jobs
             SET template_variables = $2, readme = $3, workspace_tags = $4,
                 completed_at = now(), error = $5, error_code = $6,
                 terminal_payload = $7, updated_at = now()
             WHERE id = $1",
        )
        .bind(row.id)
        .bind(encode_messages(&all_variables))
        .bind(&all_readme)
        .bind(tags)
        .bind(error)
        .bind(super::error_codes::REQUIRED_TEMPLATE_VARIABLES)
        .bind(failed.encode_to_vec())
        .execute(&mut *tx)
        .await?;
        commit_with_log_notification(tx, job_id, 0, true).await?;
        Err(StoreError::RequiredVariables(message))
    }

    async fn set_resolved_values(
        &self,
        job_id: &str,
        values: Vec<pb::VariableValue>,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin().await?;
        let row = Self::lock_job(&mut tx, job_id).await?;
        if row.completed_at.is_some() {
            return Err(StoreError::AlreadyCompleted);
        }
        sqlx::query(
            "UPDATE provisioner_jobs
             SET resolved_values = $2, resolved_values_set = true, updated_at = now()
             WHERE id = $1",
        )
        .bind(row.id)
        .bind(encode_messages(&values))
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }

    async fn complete_job(&self, job: &pb::CompletedJob, daemon_id: &str) -> StoreResult<()> {
        let mut tx = self.pool.begin().await?;
        let row = Self::lock_owned_job(&mut tx, &job.job_id, daemon_id).await?;
        sqlx::query(
            "UPDATE provisioner_jobs
             SET completed_at = now(), error = '', error_code = '',
                 terminal_payload = $2, updated_at = now()
             WHERE id = $1",
        )
        .bind(row.id)
        .bind(job.encode_to_vec())
        .execute(&mut *tx)
        .await?;
        commit_with_log_notification(tx, &job.job_id, 0, true).await
    }

    async fn fail_job(&self, job: &pb::FailedJob, daemon_id: &str) -> StoreResult<()> {
        let mut tx = self.pool.begin().await?;
        let row = Self::lock_owned_job(&mut tx, &job.job_id, daemon_id).await?;
        let error = if job.error.is_empty() {
            "provisioner job failed"
        } else {
            &job.error
        };
        sqlx::query(
            "UPDATE provisioner_jobs
             SET completed_at = now(), error = $2, error_code = $3,
                 terminal_payload = $4, updated_at = now()
             WHERE id = $1",
        )
        .bind(row.id)
        .bind(error)
        .bind(&job.error_code)
        .bind(job.encode_to_vec())
        .execute(&mut *tx)
        .await?;
        commit_with_log_notification(tx, &job.job_id, 0, true).await
    }

    async fn cancel_job(&self, job_id: &str) -> StoreResult<()> {
        let mut tx = self.pool.begin().await?;
        let row = Self::lock_job(&mut tx, job_id).await?;
        if row.completed_at.is_some() {
            return Err(StoreError::AlreadyCompleted);
        }
        sqlx::query(
            "UPDATE provisioner_jobs
             SET canceled_at = COALESCE(canceled_at, now()), updated_at = now()
             WHERE id = $1",
        )
        .bind(row.id)
        .execute(&mut *tx)
        .await?;
        Self::notify(&mut tx, JOB_CANCELED_CHANNEL, json!({"job_id": job_id})).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn job(&self, job_id: &str) -> StoreResult<JobRecord> {
        let id = Self::parse_uuid(job_id, "job_id")?;
        let sql = format!("SELECT {JOB_COLUMNS} FROM provisioner_jobs WHERE id = $1");
        let row = sqlx::query_as::<_, JobRow>(AssertSqlSafe(sql))
            .bind(id)
            .fetch_optional(&self.pool)
            .await?
            .ok_or_else(|| StoreError::NotFound(job_id.to_string()))?;
        let mut job = Self::decode_job(row)?;
        let logs = sqlx::query_as::<_, (String, String, i64, String, String)>(
            "SELECT source, level::text, created_at_ms, stage, output
             FROM provisioner_job_logs WHERE job_id = $1 ORDER BY id",
        )
        .bind(id)
        .fetch_all(&self.pool)
        .await?;
        job.logs = logs
            .into_iter()
            .map(|(source, level, created_at_ms, stage, output)| pb::Log {
                source: proto_log_source(&source),
                level: proto_log_level(&level),
                created_at_ms,
                stage,
                output,
            })
            .collect();
        Ok(job)
    }

    fn watch_canceled(&self, job_id: &str) -> watch::Receiver<bool> {
        let (tx, rx) = watch::channel(false);
        let pool = self.pool.clone();
        let job_id = job_id.to_string();
        let mut notifications = self.events.cancel_tx.subscribe();
        tokio::spawn(async move {
            let Ok(id) = Uuid::parse_str(&job_id) else {
                return;
            };
            loop {
                let canceled = sqlx::query_scalar::<_, bool>(
                    "SELECT canceled_at IS NOT NULL FROM provisioner_jobs WHERE id = $1",
                )
                .bind(id)
                .fetch_optional(&pool)
                .await;
                match canceled {
                    Ok(Some(true)) => {
                        tx.send_replace(true);
                        return;
                    }
                    Ok(Some(false)) => {}
                    Ok(None) | Err(_) => return,
                }
                if tx.is_closed() {
                    return;
                }
                let changed =
                    tokio::time::timeout(Duration::from_secs(30), notifications.recv()).await;
                match changed {
                    Ok(Ok(notified)) if notified == job_id => {}
                    Ok(Ok(_)) => continue,
                    Ok(Err(broadcast::error::RecvError::Lagged(_))) | Err(_) => {}
                    Ok(Err(broadcast::error::RecvError::Closed)) => return,
                }
            }
        });
        rx
    }

    fn subscribe_wake(&self) -> broadcast::Receiver<u64> {
        self.events.wake_tx.subscribe()
    }

    async fn register_daemon(&self, reg: &DaemonRegistration) -> StoreResult<DaemonInfo> {
        let organization_id = Self::parse_uuid(&reg.organization_id, "organization_id")?;
        let tags = serde_json::to_value(&reg.tags)?;
        let sql = format!(
            "INSERT INTO provisioners (
                 organization_id, key_id, name, provisioners, tags, version,
                 api_version, last_seen_at, status, updated_at
             ) VALUES (
                 $1, $2, $3,
                 ARRAY(SELECT CAST(unnest($4::text[]) AS provisioner_type)),
                 $5, $6, $7, now(), 'idle', now()
             )
             ON CONFLICT (organization_id, name) DO UPDATE SET
                 provisioners = EXCLUDED.provisioners, tags = EXCLUDED.tags,
                 version = EXCLUDED.version, api_version = EXCLUDED.api_version,
                 last_seen_at = now(), status = 'idle', updated_at = now()
             WHERE provisioners.key_id = EXCLUDED.key_id
             RETURNING {DAEMON_COLUMNS}"
        );
        let row = sqlx::query_as::<_, DaemonRow>(AssertSqlSafe(sql))
            .bind(organization_id)
            .bind(&reg.key_id)
            .bind(&reg.name)
            .bind(&reg.provisioners)
            .bind(tags)
            .bind(&reg.build_version)
            .bind(&reg.api_version)
            .fetch_optional(&self.pool)
            .await?;
        let Some(row) = row else {
            return Err(StoreError::PermissionDenied(
                "daemon name is already bound to another key".into(),
            ));
        };
        Self::decode_daemon(row)
    }

    async fn resolve_organization_id(&self, declared: &str) -> StoreResult<Option<String>> {
        // A PSK daemon may name its organization either by name (stable
        // across environments) or by id; the lower(name) match mirrors the
        // organizations_name_active unique index.
        let resolved = if let Ok(id) = Uuid::parse_str(declared) {
            sqlx::query_scalar::<_, Uuid>(
                "SELECT id FROM organizations WHERE id = $1 AND deleted_at IS NULL",
            )
            .bind(id)
            .fetch_optional(&self.pool)
            .await?
        } else {
            sqlx::query_scalar::<_, Uuid>(
                "SELECT id FROM organizations WHERE lower(name) = lower($1) AND deleted_at IS NULL",
            )
            .bind(declared)
            .fetch_optional(&self.pool)
            .await?
        };
        let Some(id) = resolved else {
            // A fresh deployment has no organization until the first account
            // exists; keep the daemon retrying (loudly) instead of exiting
            // over an ordering the operator cannot control.
            let provisioned: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM organizations WHERE deleted_at IS NULL)",
            )
            .fetch_one(&self.pool)
            .await?;
            return if provisioned {
                Ok(None)
            } else {
                Err(StoreError::Unavailable(
                    "the deployment has no organization yet: complete initial setup before \
                     connecting a provisioner daemon"
                        .into(),
                ))
            };
        };
        Ok(Some(id.to_string()))
    }

    async fn touch_daemon(&self, daemon_id: &str) -> StoreResult<()> {
        let id = Self::parse_uuid(daemon_id, "daemon_id")?;
        let result = sqlx::query(
            "UPDATE provisioners
             SET last_seen_at = now(), updated_at = now(),
                 status = CASE WHEN status = 'offline' THEN 'idle' ELSE status END
             WHERE id = $1",
        )
        .bind(id)
        .execute(&self.pool)
        .await?;
        if result.rows_affected() == 0 {
            return Err(StoreError::NotFound(daemon_id.to_string()));
        }
        Ok(())
    }

    async fn set_daemon_status(&self, daemon_id: &str, status: DaemonStatus) -> StoreResult<()> {
        let id = Self::parse_uuid(daemon_id, "daemon_id")?;
        let result = sqlx::query(
            "UPDATE provisioners SET status = $2, last_seen_at = now(), updated_at = now() WHERE id = $1",
        )
        .bind(id)
        .bind(daemon_status_name(status))
        .execute(&self.pool)
        .await?;
        if result.rows_affected() == 0 {
            return Err(StoreError::NotFound(daemon_id.to_string()));
        }
        Ok(())
    }

    async fn daemon_status(&self, daemon_id: &str) -> StoreResult<DaemonStatus> {
        let id = Self::parse_uuid(daemon_id, "daemon_id")?;
        let status: Option<String> =
            sqlx::query_scalar("SELECT status FROM provisioners WHERE id = $1")
                .bind(id)
                .fetch_optional(&self.pool)
                .await?;
        daemon_status(&status.ok_or_else(|| StoreError::NotFound(daemon_id.to_string()))?)
    }

    async fn key_exists(&self, key_id: &str) -> bool {
        if key_id.starts_with("psk:") || key_id.starts_with("session:") {
            return true;
        }
        let Ok(id) = Uuid::parse_str(key_id) else {
            return false;
        };
        match sqlx::query("SELECT id FROM provisioner_keys WHERE id = $1")
            .bind(id)
            .fetch_optional(&self.pool)
            .await
        {
            Ok(row) => row.is_some(),
            Err(error) => {
                warn!(%error, "provisioner key existence check failed");
                false
            }
        }
    }

    async fn mark_stale_daemons_offline(
        &self,
        now: DateTime<Utc>,
        stale_after: TimeDelta,
    ) -> StoreResult<()> {
        sqlx::query(
            "UPDATE provisioners SET status = 'offline', updated_at = now()
             WHERE status <> 'offline' AND last_seen_at <= $1",
        )
        .bind(now - stale_after)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn reap_expired_leases(&self, now: DateTime<Utc>) -> StoreResult<Vec<String>> {
        let mut tx = self.pool.begin().await?;
        let rows = sqlx::query_as::<_, (Uuid, String)>(
            "SELECT j.id, p.name
             FROM provisioner_jobs j
             JOIN provisioners p ON p.id = j.worker_id
             WHERE j.completed_at IS NULL AND j.started_at IS NOT NULL
               AND j.lease_expires_at <= $1 AND p.status = 'offline'
             FOR UPDATE OF j, p",
        )
        .bind(now)
        .fetch_all(&mut *tx)
        .await?;
        let mut failed = Vec::with_capacity(rows.len());
        for (id, name) in rows {
            sqlx::query(
                "UPDATE provisioner_jobs
                 SET completed_at = now(), error = $2, error_code = '', updated_at = now()
                 WHERE id = $1 AND completed_at IS NULL",
            )
            .bind(id)
            .bind(dead_daemon_error(&name))
            .execute(&mut *tx)
            .await?;
            Self::notify(
                &mut tx,
                JOB_LOG_CHANNEL,
                json!({"job_id": id, "created_after": 0, "end_of_logs": true}),
            )
            .await?;
            failed.push(id.to_string());
        }
        tx.commit().await?;
        Ok(failed)
    }

    async fn put_file(&self, kind: i32, sha256: &[u8], data: Vec<u8>) -> StoreResult<()> {
        let mimetype = file_mimetype(kind)?;
        if sha256.len() != 32 {
            return Err(StoreError::Other(
                "file SHA-256 must contain 32 bytes".into(),
            ));
        }
        sqlx::query(
            "INSERT INTO files (hash, kind, created_by, mimetype, data)
             VALUES ($1, $2, $3, $4, $5)
             ON CONFLICT (hash, kind) DO UPDATE SET
                 mimetype = EXCLUDED.mimetype, data = EXCLUDED.data",
        )
        .bind(hex::encode(sha256))
        .bind(kind)
        .bind(Uuid::nil())
        .bind(mimetype)
        .bind(data)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn get_file(&self, kind: i32, sha256: &[u8]) -> StoreResult<Option<Vec<u8>>> {
        file_mimetype(kind)?;
        if sha256.len() != 32 {
            return Err(StoreError::Other(
                "file SHA-256 must contain 32 bytes".into(),
            ));
        }
        Ok(
            sqlx::query_scalar("SELECT data FROM files WHERE hash = $1 AND kind = $2")
                .bind(hex::encode(sha256))
                .bind(kind)
                .fetch_optional(&self.pool)
                .await?,
        )
    }
}

async fn insert_log(
    tx: &mut Transaction<'_, Postgres>,
    job_id: Uuid,
    log: &pb::Log,
) -> StoreResult<()> {
    sqlx::query(
        "INSERT INTO provisioner_job_logs
             (job_id, source, level, created_at_ms, stage, output)
         VALUES ($1, $2, $3::log_level, $4, $5, $6)",
    )
    .bind(job_id)
    .bind(log_source(log.source))
    .bind(log_level(log.level))
    .bind(log.created_at_ms)
    .bind(&log.stage)
    .bind(&log.output)
    .execute(&mut **tx)
    .await?;
    Ok(())
}
