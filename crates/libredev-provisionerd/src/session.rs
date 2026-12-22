//! Daemon-to-provisioner session contract (spec 06 "Internal provisioner
//! service"), consumed by the Terraform bridge.
//!
//! Rules preserved from the reference `Session` contract: `Config` first;
//! `init` before `parse`/`plan`; `plan` before `apply` (the plan artifact
//! stays in the session, never on the wire); `graph` after `plan`/`apply`
//! selecting `PLAN` or `STATE`; cancellation is cooperative via
//! [`CancellationToken`] and must still yield a complete-message result.
//!
//! Module archives cross this boundary as raw bytes plus their SHA-256 in
//! [`pb::InitComplete`]; the daemon transport owns `UploadFile` and is the
//! only party that may mint a `FileRef`.

use async_trait::async_trait;
use libredev_proto::provisioner::v1 as pb;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

/// Provisioner log line sink; the daemon flushes these on the `UpdateJob`
/// stream (debounced, ~250 ms).
pub type LogSink = mpsc::Sender<pb::Log>;

#[derive(Debug, thiserror::Error)]
pub enum ProvisionerError {
    /// Job failed with an optional stable `error_code`
    /// (`crate::store::error_codes`).
    #[error("{message}")]
    Job {
        code: Option<String>,
        message: String,
    },
    #[error("provisioner session canceled")]
    Canceled,
    #[error("daemon update stream closed")]
    UpdateStreamClosed,
    #[error(transparent)]
    Other(#[from] std::io::Error),
}

impl ProvisionerError {
    #[must_use]
    pub fn job(message: impl Into<String>) -> Self {
        Self::Job {
            code: None,
            message: message.into(),
        }
    }
    #[must_use]
    pub fn with_code(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self::Job {
            code: Some(code.into()),
            message: message.into(),
        }
    }
    /// Stable machine code for `FailedJob.error_code`.
    #[must_use]
    pub fn error_code(&self) -> Option<String> {
        match self {
            Self::Job { code, .. } => code.clone(),
            Self::Canceled => None,
            Self::UpdateStreamClosed => None,
            Self::Other(_) => None,
        }
    }
}

pub type ProvisionerResult<T> = Result<T, ProvisionerError>;

/// A provisioner implementation (e.g. the Terraform bridge): one session
/// per job.
#[async_trait]
pub trait Provisioner: Send + Sync {
    async fn session(&self, cfg: pb::Config) -> Box<dyn ProvisionerSession>;
}

/// One job's parse/plan/apply/graph session against a provisioner.
#[async_trait]
pub trait ProvisionerSession: Send {
    async fn init(
        &mut self,
        req: pb::InitRequest,
        log: LogSink,
        cancel: CancellationToken,
    ) -> ProvisionerResult<pb::InitComplete>;

    async fn parse(
        &mut self,
        req: pb::ParseRequest,
        log: LogSink,
        cancel: CancellationToken,
    ) -> ProvisionerResult<pb::ParseComplete>;

    async fn plan(
        &mut self,
        req: pb::PlanRequest,
        log: LogSink,
        cancel: CancellationToken,
    ) -> ProvisionerResult<pb::PlanComplete>;

    async fn apply(
        &mut self,
        req: pb::ApplyRequest,
        log: LogSink,
        cancel: CancellationToken,
    ) -> ProvisionerResult<pb::ApplyComplete>;

    async fn graph(
        &mut self,
        req: pb::GraphRequest,
        log: LogSink,
        cancel: CancellationToken,
    ) -> ProvisionerResult<pb::GraphComplete>;

    /// The job working directory once init has created one; implementations
    /// without an exposed directory keep the `None` default.
    fn job_dir(&self) -> Option<&std::path::Path> {
        None
    }
}

/// Convenience for building daemon-authored stage logs.
#[must_use]
pub fn stage_log(stage: &str, output: &str) -> pb::Log {
    pb::Log {
        source: pb::LogSource::ProvisionerDaemon as i32,
        level: pb::LogLevel::Info as i32,
        created_at_ms: chrono::Utc::now().timestamp_millis(),
        stage: stage.to_string(),
        output: output.to_string(),
    }
}
