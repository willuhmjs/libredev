//! Monotone lifecycle queue, durable across restarts (spec 07 "Lifecycle is a
//! monotone queue"). States are appended in explicit lifecycle order and the
//! reporter drains the queue in order after reconnect instead of collapsing to
//! the newest value.

use chrono::{DateTime, Utc};
use libredev_agent_api::{AgentLifecycle, LifecycleRequest};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Debug, thiserror::Error)]
pub enum LifecycleError {
    #[error("lifecycle state {to:?} cannot follow {from:?}: invalid transition")]
    InvalidTransition {
        from: Option<AgentLifecycle>,
        to: AgentLifecycle,
    },
    #[error("lifecycle build id must be nonempty and contain only letters, digits, '-' or '_'")]
    InvalidBuildId,
    #[error("lifecycle journal decode: {0}")]
    Journal(String),
    #[error("lifecycle journal io: {0}")]
    Io(#[source] std::io::Error),
}

#[derive(Serialize, Deserialize, Clone, Debug)]
struct JournalRecord {
    state: AgentLifecycle,
    changed_at: DateTime<Utc>,
    idempotency_key: String,
    acked: bool,
}

/// Durable lifecycle journal plus the in-flight ordering rules.
pub struct LifecycleQueue {
    path: PathBuf,
    records: Vec<JournalRecord>,
}

impl LifecycleQueue {
    /// Open the legacy unscoped journal at `<state_dir>/lifecycle.jsonl`.
    ///
    /// New connection supervisors should use [`Self::open_for_build`] so a new
    /// workspace build cannot inherit terminal states from an earlier build.
    ///
    /// # Errors
    ///
    /// Returns an error if the journal cannot be read, decoded, or created.
    pub fn open(state_dir: &Path) -> Result<Self, LifecycleError> {
        Self::open_path(state_dir.join("lifecycle.jsonl"))
    }

    /// Open (and replay) the journal at
    /// `<state_dir>/lifecycle/<build-id>.jsonl`.
    ///
    /// # Errors
    ///
    /// Returns [`LifecycleError::InvalidBuildId`] for an unsafe build id, or an
    /// I/O, decoding, or transition error if the journal cannot be replayed.
    pub fn open_for_build(state_dir: &Path, build_id: &str) -> Result<Self, LifecycleError> {
        if build_id.is_empty()
            || !build_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        {
            return Err(LifecycleError::InvalidBuildId);
        }
        Self::open_path(
            state_dir
                .join("lifecycle")
                .join(format!("{build_id}.jsonl")),
        )
    }

    fn open_path(path: PathBuf) -> Result<Self, LifecycleError> {
        let dir = path.parent().ok_or(LifecycleError::InvalidBuildId)?;
        std::fs::create_dir_all(dir).map_err(LifecycleError::Io)?;
        let mut records = Vec::new();
        if path.exists() {
            let raw = std::fs::read_to_string(&path).map_err(LifecycleError::Io)?;
            let mut previous = None;
            for line in raw.lines() {
                if line.trim().is_empty() {
                    continue;
                }
                let rec: JournalRecord = serde_json::from_str(line)
                    .map_err(|e| LifecycleError::Journal(e.to_string()))?;
                if state_key(rec.state).is_none()
                    || (previous.is_some_and(|from| from != rec.state)
                        && !valid_transition(previous, rec.state))
                {
                    return Err(LifecycleError::InvalidTransition {
                        from: previous,
                        to: rec.state,
                    });
                }
                previous = Some(rec.state);
                records.push(rec);
            }
        }
        Ok(Self { path, records })
    }

    /// Last state durably recorded, if any.
    #[must_use]
    pub fn last(&self) -> Option<AgentLifecycle> {
        self.records.last().map(|r| r.state)
    }

    /// Append an explicit valid transition. Repeats of the newest known state
    /// are deduplicated. A journal may be opened at any known state because
    /// acknowledgement compaction can remove earlier records.
    ///
    /// # Errors
    ///
    /// Returns [`LifecycleError::InvalidTransition`] when `state` is unknown or
    /// is not an allowed successor of the newest state.
    pub fn push(
        &mut self,
        state: AgentLifecycle,
    ) -> Result<Option<LifecycleRequest>, LifecycleError> {
        let last = self.last();
        let Some(key) = state_key(state) else {
            return Err(LifecycleError::InvalidTransition {
                from: last,
                to: state,
            });
        };
        if let Some(from) = last {
            if state == from {
                return Ok(None);
            }
            if !valid_transition(Some(from), state) {
                return Err(LifecycleError::InvalidTransition {
                    from: Some(from),
                    to: state,
                });
            }
        }
        let record = JournalRecord {
            state,
            changed_at: Utc::now(),
            idempotency_key: format!("{key}-{}", uuid::Uuid::new_v4()),
            acked: false,
        };
        self.append_durable(&record)?;
        let req = LifecycleRequest::from(&record);
        self.records.push(record);
        Ok(Some(req))
    }

    /// Unacknowledged states in append order; the reporter drains these in
    /// order after reconnect.
    #[must_use]
    pub fn pending(&self) -> Vec<LifecycleRequest> {
        self.records
            .iter()
            .filter(|r| !r.acked)
            .map(LifecycleRequest::from)
            .collect()
    }

    /// Mark one idempotency key acknowledged by the server and compact the
    /// journal.
    ///
    /// # Errors
    ///
    /// [`LifecycleError::Io`] on rewrite failure.
    pub fn ack(&mut self, idempotency_key: &str) -> Result<(), LifecycleError> {
        for r in &mut self.records {
            if r.idempotency_key == idempotency_key {
                r.acked = true;
            }
        }
        // Keep only the newest acked record (ordering memory) plus all
        // pending records.
        let newest_acked_key = self
            .records
            .iter()
            .rposition(|r| r.acked)
            .map(|i| self.records[i].idempotency_key.clone());
        self.records
            .retain(|r| !r.acked || Some(&r.idempotency_key) == newest_acked_key.as_ref());
        self.rewrite()
    }

    fn append_durable(&self, record: &JournalRecord) -> Result<(), LifecycleError> {
        use std::io::Write;
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
            .map_err(LifecycleError::Io)?;
        let line =
            serde_json::to_string(record).map_err(|e| LifecycleError::Journal(e.to_string()))?;
        writeln!(file, "{line}").map_err(LifecycleError::Io)?;
        file.sync_all().map_err(LifecycleError::Io)
    }

    fn rewrite(&self) -> Result<(), LifecycleError> {
        use std::io::Write;

        let mut buf = String::new();
        for r in &self.records {
            let line =
                serde_json::to_string(r).map_err(|e| LifecycleError::Journal(e.to_string()))?;
            buf.push_str(&line);
            buf.push('\n');
        }
        let tmp = self
            .path
            .with_extension(format!("jsonl.{}.tmp", uuid::Uuid::new_v4()));
        let result = (|| {
            let mut file = std::fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(&tmp)
                .map_err(LifecycleError::Io)?;
            file.write_all(buf.as_bytes()).map_err(LifecycleError::Io)?;
            file.sync_all().map_err(LifecycleError::Io)?;
            std::fs::rename(&tmp, &self.path).map_err(LifecycleError::Io)?;
            sync_parent(&self.path).map_err(LifecycleError::Io)
        })();
        if result.is_err() {
            let _ = std::fs::remove_file(&tmp);
        }
        result
    }
}

#[cfg(unix)]
fn sync_parent(path: &Path) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::File::open(parent)?.sync_all()?;
    }
    Ok(())
}

#[cfg(not(unix))]
fn sync_parent(_path: &Path) -> std::io::Result<()> {
    Ok(())
}

impl From<&JournalRecord> for LifecycleRequest {
    fn from(r: &JournalRecord) -> Self {
        Self {
            state: r.state,
            changed_at: r.changed_at,
            idempotency_key: r.idempotency_key.clone(),
        }
    }
}

#[allow(
    unreachable_patterns,
    reason = "unknown future states must stay invalid"
)]
fn state_key(state: AgentLifecycle) -> Option<&'static str> {
    match state {
        AgentLifecycle::Created => Some("created"),
        AgentLifecycle::Starting => Some("starting"),
        AgentLifecycle::StartTimeout => Some("start_timeout"),
        AgentLifecycle::StartError => Some("start_error"),
        AgentLifecycle::Ready => Some("ready"),
        AgentLifecycle::ShuttingDown => Some("shutting_down"),
        AgentLifecycle::ShutdownTimeout => Some("shutdown_timeout"),
        AgentLifecycle::ShutdownError => Some("shutdown_error"),
        AgentLifecycle::Off => Some("off"),
        _ => None,
    }
}

fn valid_transition(from: Option<AgentLifecycle>, to: AgentLifecycle) -> bool {
    if state_key(to).is_none() || from.is_some_and(|state| state_key(state).is_none()) {
        return false;
    }
    matches!(
        (from, to),
        (Some(AgentLifecycle::Created), AgentLifecycle::Starting)
            | (
                Some(AgentLifecycle::Starting),
                AgentLifecycle::StartTimeout | AgentLifecycle::StartError | AgentLifecycle::Ready,
            )
            | (
                Some(
                    AgentLifecycle::StartTimeout
                        | AgentLifecycle::StartError
                        | AgentLifecycle::Ready,
                ),
                AgentLifecycle::ShuttingDown,
            )
            | (
                Some(AgentLifecycle::ShuttingDown),
                AgentLifecycle::ShutdownTimeout
                    | AgentLifecycle::ShutdownError
                    | AgentLifecycle::Off,
            )
    )
}

/// Reporter: drains the queue through the API in order. Lives in the `remain`
/// class so terminal states always reach the control plane.
pub async fn drain_pending(
    api: &dyn crate::api::AgentApi,
    queue: &mut LifecycleQueue,
) -> crate::api::Result<usize> {
    let mut sent = 0;
    for req in queue.pending() {
        api.lifecycle(req.clone()).await?;
        queue
            .ack(&req.idempotency_key)
            .map_err(|e| crate::api::ApiError::Transport(e.to_string()))?;
        sent += 1;
    }
    Ok(sent)
}
