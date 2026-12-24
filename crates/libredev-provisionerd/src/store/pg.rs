use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, TimeDelta, Utc};
use libredev_db::coord::{self, LockSection};
use libredev_proto::provisioner::v1 as pb;
use prost::Message;
use serde_json::{Value, json};
use sqlx::postgres::PgListener;
use sqlx::{AssertSqlSafe, FromRow, PgConnection, PgPool, Postgres, Transaction};
use tokio::sync::{broadcast, watch};
use tracing::warn;
use uuid::Uuid;

use super::{
    Claim, DaemonInfo, DaemonRegistration, DaemonRetention, DaemonRetentionReport, DaemonStatus,
    DbStore, Initiator, JobClaim, JobKind, JobRecord, JobStatus, JobTimeouts, LOG_CAP_BYTES,
    LOG_OVERFLOW_LINE, NewJob, StoreError, StoreResult, TimeoutFailure, TimeoutReason,
    UpdateOutcome, daemonless_pending_error, dead_daemon_error, hung_daemon_error,
    missing_required_variables, redacted,
};
use crate::tags::{Tags, normalize_daemon_tags, normalize_tags, session_user_id};

pub const JOB_POSTED_CHANNEL: &str = "provisioner_job_posted";
pub const JOB_LOG_CHANNEL: &str = "provisioner_job_log";
pub const JOB_CANCELED_CHANNEL: &str = "provisioner_job_canceled";
const NOTIFY_CHANNELS: &[&str] = &[JOB_POSTED_CHANNEL, JOB_LOG_CHANNEL, JOB_CANCELED_CHANNEL];
const MODULE_ARCHIVE_MIMETYPE: &str = "application/vnd.libredev.module-archive";

fn job_tag_error(error: crate::tags::TagError) -> StoreError {
    StoreError::Other(format!("invalid provisioner job tags: {error}"))
}

fn daemon_tag_error(error: crate::tags::TagError) -> StoreError {
    StoreError::PermissionDenied(format!("invalid provisioner daemon tags: {error}"))
}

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

/// Locked recheck row for a started job candidate of the timeout detector.
#[derive(Debug, FromRow)]
struct HungRecheck {
    completed_at: Option<DateTime<Utc>>,
    started_at: Option<DateTime<Utc>>,
    updated_at: DateTime<Utc>,
    lease_expires_at: Option<DateTime<Utc>>,
    lease_ttl_ms: i64,
    worker_id: Option<Uuid>,
}

/// Locked recheck row for a queued job candidate of the timeout detector.
#[derive(Debug, FromRow)]
struct PendingRecheck {
    completed_at: Option<DateTime<Utc>>,
    started_at: Option<DateTime<Utc>>,
    updated_at: DateTime<Utc>,
    organization_id: Uuid,
    provisioner: String,
    tags: Value,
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
        let owner_id = initiator_id.to_string();
        let tags = normalize_tags(&job.tags, Some(&owner_id)).map_err(job_tag_error)?;
        let tags = serde_json::to_value(&tags)?;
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
        let mut daemon = Self::decode_daemon(daemon)?;
        daemon.tags =
            normalize_daemon_tags(&daemon.tags, &daemon.key_id).map_err(daemon_tag_error)?;
        let claim_tags = normalize_tags(&claim.tags, session_user_id(&daemon.key_id))
            .map_err(daemon_tag_error)?;
        let claim_provisioners: BTreeSet<_> = claim.provisioners.iter().collect();
        let daemon_provisioners: BTreeSet<_> = daemon.provisioners.iter().collect();
        if daemon.organization_id != claim.organization_id
            || daemon.tags != claim_tags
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

        let tags = serde_json::to_value(&claim_tags)?;
        let lease_ttl_ms = claim.lease_ttl.num_milliseconds();
        if lease_ttl_ms <= 0 {
            return Err(StoreError::Other("lease TTL must be positive".into()));
        }
        // Compare reserved tags after their legacy defaults, then apply
        // jsonb containment only to ordinary tags. This keeps old `{}` rows
        // organization-only while preventing a user-scoped job with a missing
        // or spoofed owner from matching a user daemon. Present non-string
        // reserved values fail closed instead of being coalesced into a valid
        // organization scope. Untagged organization jobs additionally require
        // an exact ordinary-tag match, as in the acquirer contract.
        let sql = format!(
            "WITH candidate AS (
                 SELECT id FROM provisioner_jobs
                 WHERE started_at IS NULL AND completed_at IS NULL
                   AND canceled_at IS NULL
                   AND organization_id = $1
                   AND provisioner::text = ANY($2)
                   AND jsonb_typeof(tags) = 'object'
                   AND CASE WHEN tags ? 'scope'
                            THEN jsonb_typeof(tags->'scope') = 'string' ELSE TRUE END
                   AND CASE WHEN tags ? 'owner'
                            THEN jsonb_typeof(tags->'owner') = 'string' ELSE TRUE END
                   AND COALESCE(tags->>'scope', 'organization') = $3->>'scope'
                   AND COALESCE(tags->>'owner', '') = $3->>'owner'
                   AND (tags - 'scope' - 'owner') <@ ($3 - 'scope' - 'owner')
                   AND (
                       (tags - 'scope' - 'owner') <> '{{}}'::jsonb
                       OR COALESCE(tags->>'scope', 'organization') <> 'organization'
                       OR COALESCE(tags->>'owner', '') <> ''
                       OR ($3 - 'scope' - 'owner') = '{{}}'::jsonb
                   )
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
        if let Some(pb::completed_job::Type::TemplateImport(import)) = &job.r#type {
            persist_version_presets(&mut tx, row.id, import).await?;
        }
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
        // An unclaimed job has no daemon that could cooperatively observe the
        // cancellation, so terminate it here. A claimed/running job stays in
        // `canceling` until its owner reports a terminal result.
        sqlx::query(
            "UPDATE provisioner_jobs
             SET canceled_at = COALESCE(canceled_at, now()),
                 completed_at = CASE WHEN $2 THEN now() ELSE completed_at END,
                 updated_at = now()
             WHERE id = $1",
        )
        .bind(row.id)
        .bind(row.started_at.is_none())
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
        let tags = normalize_daemon_tags(&reg.tags, &reg.key_id).map_err(daemon_tag_error)?;
        let tags = serde_json::to_value(&tags)?;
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
        // The liveness clock is `COALESCE(last_seen_at, created_at)`: a
        // never-connected row (NULL `last_seen_at`, possible for legacy
        // or hand-seeded rows even though registration always stamps
        // contact) ages on its registration time, exactly as the
        // inventory display and the retention pass read it. Without the
        // fallback such a row would stay online forever and also never
        // satisfy the retention pass's `status = 'offline'` gate.
        sqlx::query(
            "UPDATE provisioners SET status = 'offline', updated_at = now()
             WHERE status <> 'offline' AND COALESCE(last_seen_at, created_at) <= $1",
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

    async fn reap_timed_out_jobs(
        &self,
        now: DateTime<Utc>,
        timeouts: &JobTimeouts,
    ) -> StoreResult<Vec<TimeoutFailure>> {
        if !timeouts.enabled() {
            return Ok(Vec::new());
        }
        // HA election: exactly one provisionerd replica runs the detector
        // per tick (`coord::acquire` is the clean-skip election). A peer
        // holding the section means this replica no-ops and retries next
        // interval; the lock is transaction-scoped, so a crashed winner
        // strands nothing.
        let Some(mut guard) =
            coord::acquire(&self.pool, LockSection::Leader(JobTimeouts::ELECTION_JOB)).await?
        else {
            return Ok(Vec::new());
        };
        let tx = guard.tx();
        let mut failures = Vec::new();
        let mut budget = timeouts.batch_limit;
        if timeouts.hung_after > TimeDelta::zero() {
            reap_hung_jobs(&mut *tx, now, timeouts.hung_after, &mut budget, &mut failures).await?;
        }
        if budget > 0 && timeouts.pending_after > TimeDelta::zero() {
            reap_daemonless_pending(&mut *tx, now, timeouts.pending_after, &mut budget, &mut failures)
                .await?;
        }
        guard.commit().await?;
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
        // HA election: exactly one provisionerd replica reclaims rows
        // per tick (`coord::acquire` is the clean-skip election, the
        // same pattern the timeout detector uses under its own section).
        // A peer holding the section means this replica no-ops and
        // retries next interval; the lock is transaction-scoped, so a
        // crashed winner strands nothing.
        let Some(mut guard) =
            coord::acquire(&self.pool, LockSection::Leader(DaemonRetention::ELECTION_DAEMONS))
                .await?
        else {
            return Ok(DaemonRetentionReport::default());
        };
        let (scanned, purged) = prune_offline_daemon_rows(
            &mut *guard.tx(),
            now - retention.window,
            retention.batch_limit,
        )
        .await?;
        guard.commit().await?;
        Ok(DaemonRetentionReport { scanned, purged })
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
             ON CONFLICT (hash, kind, created_by) DO UPDATE SET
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
        Ok(sqlx::query_scalar(
            "SELECT data FROM files
                 WHERE hash = $1 AND kind = $2 AND created_by = $3",
        )
        .bind(hex::encode(sha256))
        .bind(kind)
        .bind(Uuid::nil())
        .fetch_optional(&self.pool)
        .await?)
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

/// One hung-arm pass of the timeout detector, running inside the election
/// transaction.
///
/// Candidates are queued-then-locked per row: the snapshot `SELECT` bounds
/// the pass (`LIMIT budget`), and each candidate is re-locked
/// (`FOR UPDATE SKIP LOCKED`) with its status, lease renewal time, and
/// `updated_at` rechecked before it terminalizes. A row a daemon renews,
/// claims, or completes concurrently is skipped, never forced. The last
/// daemon progress is the lease renewal (`expires - ttl`), falling back to
/// `started_at`; daemon liveness is not progress — that is the whole point
/// of this detector.
async fn reap_hung_jobs(
    tx: &mut Transaction<'_, Postgres>,
    now: DateTime<Utc>,
    hung_after: TimeDelta,
    budget: &mut i64,
    failures: &mut Vec<TimeoutFailure>,
) -> StoreResult<()> {
    let floor = now - hung_after;
    let candidates = sqlx::query_scalar::<_, Uuid>(
        "SELECT id FROM provisioner_jobs
         WHERE completed_at IS NULL AND started_at IS NOT NULL
           AND lease_expires_at IS NOT NULL
           AND lease_expires_at <= $2
           AND lease_expires_at - (lease_ttl_ms * interval '1 millisecond') <= $1
         ORDER BY lease_expires_at
         LIMIT $3",
    )
    .bind(floor)
    .bind(now)
    .bind(*budget)
    .fetch_all(&mut **tx)
    .await?;
    for id in candidates {
        if *budget <= 0 {
            break;
        }
        let row = sqlx::query_as::<_, HungRecheck>(
            "SELECT completed_at, started_at, updated_at,
                    lease_expires_at, lease_ttl_ms, worker_id
             FROM provisioner_jobs WHERE id = $1 FOR UPDATE SKIP LOCKED",
        )
        .bind(id)
        .fetch_optional(&mut **tx)
        .await?;
        // No row: a concurrent claim/terminalization holds the lock.
        let Some(row) = row else { continue };
        if row.completed_at.is_some() || row.started_at.is_none() {
            continue;
        }
        let Some(last_progress) = row
            .lease_expires_at
            .map(|expires| expires - TimeDelta::milliseconds(row.lease_ttl_ms))
        else {
            continue;
        };
        // Recheck under the row lock: the lease must still be un-renewed
        // and inactive (a live lease is daemon progress by definition),
        // and nothing may have written the row inside the hung window (a
        // late UpdateJob sets both lease and updated_at).
        if row.lease_expires_at.is_some_and(|expires| expires > now)
            || last_progress > floor
            || row.updated_at > floor
        {
            continue;
        }
        let (daemon_name, daemon_offline) = match row.worker_id {
            Some(worker) => {
                let worker_row =
                    sqlx::query_as::<_, (String, String)>("SELECT name, status FROM provisioners WHERE id = $1")
                        .bind(worker)
                        .fetch_optional(&mut **tx)
                        .await?;
                match worker_row {
                    Some((name, status)) => (name, status == "offline"),
                    None => (format!("worker {worker}"), true),
                }
            }
            None => ("unknown".to_string(), true),
        };
        // An offline owner keeps the precise crash wording; the online-
        // but-stuck case gets the timeout wording.
        let error = if daemon_offline {
            dead_daemon_error(&daemon_name)
        } else {
            hung_daemon_error(&daemon_name, hung_after)
        };
        if !terminalize_timed_out_job(tx, id, now, &error, false).await? {
            continue;
        }
        failures.push(TimeoutFailure {
            job_id: id.to_string(),
            reason: TimeoutReason::HungWorker,
            error,
        });
        *budget -= 1;
    }
    Ok(())
}

/// One daemonless-pending pass of the timeout detector, running inside the
/// election transaction.
///
/// A queued job fails only when it is older than `pending_after`, nothing
/// has written its row inside that window, and no *online* daemon matches
/// its claim domain (organization, provisioner membership, and the same
/// reserved-scope/tagset containment rules as claiming) with contact
/// inside the window. A busy-but-online fleet never loses queued work:
/// eligibility means the queue can still drain.
async fn reap_daemonless_pending(
    tx: &mut Transaction<'_, Postgres>,
    now: DateTime<Utc>,
    pending_after: TimeDelta,
    budget: &mut i64,
    failures: &mut Vec<TimeoutFailure>,
) -> StoreResult<()> {
    let floor = now - pending_after;
    let candidates = sqlx::query_scalar::<_, Uuid>(
        "SELECT id FROM provisioner_jobs
         WHERE completed_at IS NULL AND started_at IS NULL AND created_at <= $1
         ORDER BY created_at
         LIMIT $2",
    )
    .bind(floor)
    .bind(*budget)
    .fetch_all(&mut **tx)
    .await?;
    for id in candidates {
        if *budget <= 0 {
            break;
        }
        let row = sqlx::query_as::<_, PendingRecheck>(
            "SELECT completed_at, started_at, updated_at,
                    organization_id, provisioner::text AS provisioner, tags
             FROM provisioner_jobs WHERE id = $1 FOR UPDATE SKIP LOCKED",
        )
        .bind(id)
        .fetch_optional(&mut **tx)
        .await?;
        let Some(row) = row else { continue };
        // Recheck status and update time under the row lock: a concurrent
        // claim or a control-plane write inside the window defers this job.
        if row.completed_at.is_some() || row.started_at.is_some() || row.updated_at > floor {
            continue;
        }
        let served = sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS (
                 SELECT 1 FROM provisioners p
                 WHERE p.organization_id = $1
                   AND p.status <> 'offline'
                   AND p.last_seen_at > $2
                   AND p.provisioners @> ARRAY[$3::provisioner_type]
                   AND jsonb_typeof(p.tags) = 'object'
                   AND CASE WHEN p.tags ? 'scope'
                            THEN jsonb_typeof(p.tags->'scope') = 'string' ELSE TRUE END
                   AND CASE WHEN p.tags ? 'owner'
                            THEN jsonb_typeof(p.tags->'owner') = 'string' ELSE TRUE END
                   AND jsonb_typeof($4) = 'object'
                   AND CASE WHEN $4 ? 'scope'
                            THEN jsonb_typeof($4->'scope') = 'string' ELSE TRUE END
                   AND CASE WHEN $4 ? 'owner'
                            THEN jsonb_typeof($4->'owner') = 'string' ELSE TRUE END
                   AND p.tags->>'scope' = COALESCE($4->>'scope', 'organization')
                   AND p.tags->>'owner' = COALESCE($4->>'owner', '')
                   AND (p.tags - 'scope' - 'owner') @> ($4 - 'scope' - 'owner')
                   AND (
                       ($4 - 'scope' - 'owner') <> '{}'::jsonb
                       OR COALESCE($4->>'scope', 'organization') <> 'organization'
                       OR COALESCE($4->>'owner', '') <> ''
                       OR (p.tags - 'scope' - 'owner') = '{}'::jsonb
                   )
             )",
        )
        .bind(row.organization_id)
        .bind(floor)
        .bind(&row.provisioner)
        .bind(&row.tags)
        .fetch_one(&mut **tx)
        .await?;
        if served {
            continue;
        }
        let error = daemonless_pending_error().to_owned();
        if !terminalize_timed_out_job(tx, id, now, &error, true).await? {
            continue;
        }
        failures.push(TimeoutFailure {
            job_id: id.to_string(),
            reason: TimeoutReason::DaemonlessPending,
            error,
        });
        *budget -= 1;
    }
    Ok(())
}

/// Fail one timed-out job inside the caller's transaction: terminal write
/// (never requeue), the terminal ERROR log line, and the projection wake
/// on `provisioner_job_log`. The `WHERE` recheck is a belt-and-suspenders
/// guard; the candidate row is already locked by the calling pass. Returns
/// whether the row was actually terminalized.
async fn terminalize_timed_out_job(
    tx: &mut Transaction<'_, Postgres>,
    job_id: Uuid,
    now: DateTime<Utc>,
    error: &str,
    pending: bool,
) -> StoreResult<bool> {
    let pending_guard = if pending {
        " AND started_at IS NULL"
    } else {
        " AND started_at IS NOT NULL"
    };
    let sql = format!(
        "UPDATE provisioner_jobs
         SET completed_at = $2, error = $3, error_code = '', updated_at = now()
         WHERE id = $1 AND completed_at IS NULL{pending_guard}"
    );
    let updated = sqlx::query(AssertSqlSafe(sql))
        .bind(job_id)
        .bind(now)
        .bind(error)
        .execute(&mut **tx)
        .await?;
    if updated.rows_affected() == 0 {
        return Ok(false);
    }
    insert_log(
        &mut *tx,
        job_id,
        &pb::Log {
            source: pb::LogSource::ProvisionerDaemon as i32,
            level: pb::LogLevel::Error as i32,
            created_at_ms: now.timestamp_millis(),
            stage: "Timing out".to_string(),
            output: error.to_string(),
        },
    )
    .await?;
    PgStore::notify(
        &mut **tx,
        JOB_LOG_CHANNEL,
        json!({"job_id": job_id, "created_after": 0, "end_of_logs": true}),
    )
    .await?;
    Ok(true)
}

/// One bounded daemon-row reclamation pass inside the retention
/// election transaction.
///
/// Candidates are offline rows whose liveness clock
/// (`COALESCE(last_seen_at, created_at)` — a never-connected row ages on
/// its registration time) has aged past `floor` and that own no open
/// job; the pass selects at most `batch_limit` of them oldest-clock
/// first, row-locking each (`FOR UPDATE SKIP LOCKED`) so a concurrent
/// registration upsert or heartbeat touch is never raced — locked rows
/// are simply skipped this tick. The `DELETE` then re-checks offline
/// status, the aged clock, and the absence of incomplete jobs inside its
/// own `WHERE`: a daemon that reconnected between candidate selection and
/// the delete (its upsert flipped the row back to idle) keeps its row,
/// never forced. Historical `provisioner_jobs` rows are deliberately
/// untouched — the queue and its history outlive the daemon row (the
/// schema carries no foreign key), and `worker_id` remains as the
/// historical attribution. Returns `(scanned, purged)` counts only.
async fn prune_offline_daemon_rows(
    tx: &mut Transaction<'_, Postgres>,
    floor: DateTime<Utc>,
    batch_limit: i64,
) -> StoreResult<(u64, u64)> {
    if batch_limit <= 0 {
        return Err(StoreError::Other(
            "daemon retention batch limit must be positive".into(),
        ));
    }
    let candidates = sqlx::query_scalar::<_, Uuid>(
        "SELECT p.id FROM provisioners p
         WHERE p.status = 'offline'
           AND COALESCE(p.last_seen_at, p.created_at) <= $1
           AND NOT EXISTS (
               SELECT 1 FROM provisioner_jobs j
               WHERE j.worker_id = p.id AND j.completed_at IS NULL
           )
         ORDER BY COALESCE(p.last_seen_at, p.created_at), p.id
         LIMIT $2
         FOR UPDATE OF p SKIP LOCKED",
    )
    .bind(floor)
    .bind(batch_limit)
    .fetch_all(&mut **tx)
    .await?;
    let scanned = u64::try_from(candidates.len()).unwrap_or(u64::MAX);
    let result = sqlx::query(
        "DELETE FROM provisioners p
         WHERE p.id = ANY($1)
           AND p.status = 'offline'
           AND COALESCE(p.last_seen_at, p.created_at) <= $2
           AND NOT EXISTS (
               SELECT 1 FROM provisioner_jobs j
               WHERE j.worker_id = p.id AND j.completed_at IS NULL
           )",
    )
    .bind(&candidates)
    .bind(floor)
    .execute(&mut **tx)
    .await?;
    Ok((scanned, result.rows_affected()))
}

/// Projects the preset declarations of a successful template import into
/// `template_presets`/`template_preset_parameters` (decision F4). The
/// projection is fully derived from the terminal payload, so it replays
/// deterministically through delete-then-insert.
async fn persist_version_presets(
    tx: &mut Transaction<'_, Postgres>,
    job_id: Uuid,
    import: &pb::CompletedTemplateImport,
) -> StoreResult<()> {
    if import.presets.is_empty() {
        return Ok(());
    }
    let Some(version_id) =
        sqlx::query_scalar::<_, Uuid>("SELECT id FROM template_versions WHERE import_job_id = $1")
            .bind(job_id)
            .fetch_optional(&mut **tx)
            .await?
    else {
        // A terminal payload whose version row is gone has nothing to
        // project into; never fail the job over it.
        return Ok(());
    };
    sqlx::query(
        "DELETE FROM template_preset_parameters
         WHERE preset_id IN (SELECT id FROM template_presets WHERE template_version_id = $1)",
    )
    .bind(version_id)
    .execute(&mut **tx)
    .await?;
    sqlx::query("DELETE FROM template_presets WHERE template_version_id = $1")
        .bind(version_id)
        .execute(&mut **tx)
        .await?;
    // Keep the single-default invariant even if a provisioner shipped two:
    // the first in name order wins and the rest are demoted, so a metadata
    // disagreement cannot fail the whole import.
    let mut presets = import.presets.iter().collect::<Vec<_>>();
    presets.sort_by(|a, b| a.name.cmp(&b.name));
    let mut default_taken = false;
    for preset in presets {
        let mut is_default = preset.default;
        if is_default && default_taken {
            is_default = false;
            warn!(
                preset = %preset.name,
                %version_id,
                "duplicate default preset demoted during import projection"
            );
        }
        default_taken |= is_default;
        let invalidate_after_ms = parse_invalidate_after_ms(&preset.prebuild_expiration_policy)
            .map_err(|error| {
                StoreError::Other(format!(
                    "preset {:?} has an invalid prebuild expiration policy: {error}",
                    preset.name
                ))
            })?;
        let desired_instances = (preset.desired_instances > 0).then_some(preset.desired_instances);
        let preset_id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO template_presets
                 (id, template_version_id, name, description, icon, is_default,
                  desired_instances, invalidate_after_ms, schedule_cron, schedule_timezone)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, '')",
        )
        .bind(preset_id)
        .bind(version_id)
        .bind(&preset.name)
        .bind(&preset.description)
        .bind(&preset.icon)
        .bind(is_default)
        .bind(desired_instances)
        .bind(invalidate_after_ms)
        .bind(&preset.prebuild_scheduling)
        .execute(&mut **tx)
        .await?;
        for parameter in &preset.parameters {
            sqlx::query(
                "INSERT INTO template_preset_parameters (preset_id, name, value)
                 VALUES ($1, $2, $3)",
            )
            .bind(preset_id)
            .bind(&parameter.name)
            .bind(&parameter.value)
            .execute(&mut **tx)
            .await?;
        }
    }
    Ok(())
}

/// Parse a preset `prebuild.expiration_policy` duration into the
/// `template_presets.invalidate_after_ms` unit. Empty, `never`, and `off`
/// mean "members do not expire" (0). Anything else is a sum of positive
/// `<number><unit>` segments with unit `ms`, `s`, `m`, `h`, or `d`
/// (for example `90m`, `24h`, `1h30m`).
fn parse_invalidate_after_ms(policy: &str) -> Result<i64, String> {
    let trimmed = policy.trim();
    if trimmed.is_empty()
        || trimmed.eq_ignore_ascii_case("never")
        || trimmed.eq_ignore_ascii_case("off")
    {
        return Ok(0);
    }
    fn unit_ms(unit: &str) -> Option<i64> {
        match unit.to_ascii_lowercase().as_str() {
            "ms" => Some(1),
            "s" => Some(1_000),
            "m" => Some(60_000),
            "h" => Some(3_600_000),
            "d" => Some(86_400_000),
            _ => None,
        }
    }
    let mut total: i64 = 0;
    let bytes = trimmed.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        let digits_start = index;
        while index < bytes.len() && bytes[index].is_ascii_digit() {
            index += 1;
        }
        if index == digits_start {
            return Err(format!("{policy:?} is not a duration"));
        }
        let number: i64 = trimmed[digits_start..index]
            .parse()
            .map_err(|_| format!("{policy:?} has an out-of-range duration segment"))?;
        let unit_start = index;
        while index < bytes.len() && bytes[index].is_ascii_alphabetic() {
            index += 1;
        }
        let unit = &trimmed[unit_start..index];
        let factor = unit_ms(unit).ok_or_else(|| format!("unknown duration unit {unit:?}"))?;
        let contribution = number
            .checked_mul(factor)
            .ok_or_else(|| format!("duration {policy:?} overflows"))?;
        total = total
            .checked_add(contribution)
            .ok_or_else(|| format!("duration {policy:?} overflows"))?;
    }
    Ok(total)
}

#[cfg(test)]
mod preset_tests {
    use super::parse_invalidate_after_ms;

    #[test]
    fn no_expiration_spellings_read_as_zero() {
        for policy in ["", "   ", "never", "NEVER", "off", "Off"] {
            assert_eq!(
                parse_invalidate_after_ms(policy).unwrap_or(-1),
                0,
                "{policy:?}"
            );
        }
    }

    #[test]
    fn durations_parse_to_milliseconds() {
        assert_eq!(parse_invalidate_after_ms("45s").unwrap(), 45_000);
        assert_eq!(parse_invalidate_after_ms("90m").unwrap(), 5_400_000);
        assert_eq!(parse_invalidate_after_ms("24h").unwrap(), 86_400_000);
        assert_eq!(parse_invalidate_after_ms("1h30m").unwrap(), 5_400_000);
        assert_eq!(parse_invalidate_after_ms("7d").unwrap(), 604_800_000);
        assert_eq!(parse_invalidate_after_ms("500ms").unwrap(), 500);
    }

    #[test]
    fn malformed_durations_are_rejected() {
        for policy in ["30 min", "1w", "abc", "-5m", "m", "1.5h", "10"] {
            assert!(parse_invalidate_after_ms(policy).is_err(), "{policy:?}");
        }
    }
}
