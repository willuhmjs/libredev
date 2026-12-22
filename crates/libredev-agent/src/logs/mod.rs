//! Log shipping: per-source queues, 1s/1 MiB batching, bounded on-disk spool
//! with sequence-id idempotency (spec 07 "Logs"; the spool additionally
//! survives a process restart, and unconfirmed batches are simply resent
//! because every send carries `seq_from`).
//!
//! There is deliberately no retry inside the sender: on any send error the
//! queue stays intact and the session supervisor's epoch loop reconnects and
//! calls the send loop again. That is how logs produced during an outage
//! survive.

mod writer;

pub use writer::LogsWriter;

use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chrono::{DateTime, Utc};
use libredev_agent_api::{LogBatchRequest, LogEntry, LogLevel, LogLimits};
use serde::{Deserialize, Serialize};
use tokio::sync::watch;
use tokio::time::Instant;

use crate::api::AgentApi;

/// Queue age that triggers a flush.
const FLUSH_INTERVAL: Duration = Duration::from_secs(1);
/// Assumed per-line wire overhead when capping a batch at `max_batch_bytes`.
const LINE_OVERHEAD: usize = 21;

/// A queued line with its per-source monotonic sequence number.
#[derive(Clone, Debug)]
struct QueuedLine {
    seq: u64,
    entry: LogEntry,
    bytes: usize,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
struct SpoolRecord {
    seq: u64,
    created_at: DateTime<Utc>,
    level: LogLevel,
    output: String,
}

#[derive(Clone, Default)]
struct SourceQueue {
    next_seq: u64,
    queue: VecDeque<QueuedLine>,
    /// Bytes in both `queue` and `parked`; in-flight lines still count toward
    /// the aggregate bound until their acknowledgement is durable.
    bytes: usize,
    /// Batch handed to the API, parked until the send resolves (restored to
    /// the queue head on failure so the epoch loop can resend it).
    parked: VecDeque<QueuedLine>,
    /// Per-agent cap tripped by the server (`logs_overflowed`); enqueueing is
    /// disabled for this source from then on.
    overflowed: bool,
    /// When the current head entered the queue (tokio clock, pause-safe).
    head_since: Option<Instant>,
    /// Serializes every automatic and explicit send for this source.
    send_lock: Arc<tokio::sync::Mutex<()>>,
}

#[derive(Debug, thiserror::Error)]
enum ConfirmError {
    #[error("invalid log acknowledgement: {0}")]
    InvalidAcknowledgement(String),
    #[error("log spool update failed: {0}")]
    Spool(#[from] std::io::Error),
}

enum SendOutcome {
    NoBatch,
    Complete,
    Incomplete,
}

impl SourceQueue {
    fn push(&mut self, line: QueuedLine) {
        self.head_since.get_or_insert_with(Instant::now);
        self.bytes += line.bytes;
        self.queue.push_back(line);
    }

    fn head_age(&self) -> Duration {
        self.head_since
            .map(|t| Instant::now().saturating_duration_since(t))
            .unwrap_or_default()
    }

    fn refresh_head_clock(&mut self) {
        self.head_since = if self.queue.is_empty() {
            None
        } else {
            Some(Instant::now())
        };
    }
}

/// Shared handle used by producers (script runner, metadata collector) and
/// driven by [`LogSender::run`].
pub struct LogSender {
    api: Arc<dyn AgentApi>,
    limits: Mutex<LogLimits>,
    spool_dir: PathBuf,
    spool_cap: u64,
    spool_loaded: Mutex<bool>,
    // Load operations lock `spool_loaded`, then `sources`, then `limits`.
    // Other operations acquire `sources` before `limits`.
    sources: Mutex<HashMap<String, SourceQueue>>,
}

struct RestoreParked<'a> {
    sender: &'a LogSender,
    source_id: &'a str,
}

impl Drop for RestoreParked<'_> {
    fn drop(&mut self) {
        self.sender.restore(self.source_id);
    }
}

impl LogSender {
    #[must_use]
    pub fn new(
        api: Arc<dyn AgentApi>,
        limits: LogLimits,
        spool_dir: PathBuf,
        spool_cap: u64,
    ) -> Self {
        Self {
            api,
            limits: Mutex::new(limits),
            spool_dir,
            spool_cap,
            spool_loaded: Mutex::new(false),
            sources: Mutex::new(HashMap::new()),
        }
    }

    /// Apply limits negotiated after construction. Existing queued and
    /// in-flight lines are retained for delivery. New enqueues must fit the
    /// current caps; if existing bytes exceed a lowered aggregate cap, new
    /// enqueues pause until acknowledgements free enough space.
    pub fn set_limits(&self, limits: LogLimits) {
        let _sources = self.sources.lock().expect("log sender lock poisoned");
        *self.limits.lock().expect("log limits lock poisoned") = limits;
    }

    fn negotiated_limits(&self) -> LogLimits {
        self.limits
            .lock()
            .expect("log limits lock poisoned")
            .clone()
    }

    /// Replay spool files left by a previous process so unshipped lines
    /// survive a restart, continuing each source's sequence numbers. After a
    /// successful load, subsequent calls on the same sender are no-ops.
    ///
    /// # Errors
    ///
    /// I/O errors reading the spool directory.
    pub fn load_spool(&self) -> std::io::Result<()> {
        let mut spool_loaded = self.spool_loaded.lock().expect("spool load lock poisoned");
        if *spool_loaded {
            return Ok(());
        }
        let mut sources_guard = self.sources.lock().expect("log sender lock poisoned");
        let mut sources = sources_guard.clone();
        std::fs::create_dir_all(&self.spool_dir)?;
        let paths: Vec<PathBuf> = std::fs::read_dir(&self.spool_dir)?
            .map(|entry| entry.map(|entry| entry.path()))
            .collect::<std::io::Result<_>>()?;

        // The high-water files are authoritative even when their JSONL spool
        // is empty. Invalid values fail loading rather than reusing old seqs.
        Self::load_seq_marks(&paths, &mut sources)?;

        let limits = self.negotiated_limits();
        let queue_cap = usize::try_from(limits.max_total_bytes).unwrap_or(usize::MAX);
        let line_cap = limits.max_line_bytes.min(limits.max_batch_bytes);
        let mut total_bytes = sources
            .values()
            .fold(0usize, |total, source| total.saturating_add(source.bytes));
        for path in paths.iter().filter(|path| {
            path.extension().and_then(|extension| extension.to_str()) == Some("jsonl")
        }) {
            let Some(stem) = path.file_stem().and_then(|stem| stem.to_str()) else {
                continue;
            };
            let raw = std::fs::read_to_string(path)?;
            let mut records = Vec::new();
            for (index, line) in raw.lines().enumerate() {
                let record = serde_json::from_str::<SpoolRecord>(line).map_err(|error| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        format!(
                            "invalid spool record in {} at line {}: {error}",
                            path.display(),
                            index + 1
                        ),
                    )
                })?;
                records.push(record);
            }
            records.sort_by_key(|record| record.seq);

            let source = sources.entry(stem.to_owned()).or_default();
            let mut previous: Option<SpoolRecord> = None;
            for rec in records {
                let record_next = rec.seq.checked_add(1).ok_or_else(|| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        format!("sequence overflow in {}", path.display()),
                    )
                })?;
                if let Some(previous) = previous.as_ref()
                    && previous.seq == rec.seq
                {
                    if previous != &rec {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            format!(
                                "conflicting duplicate sequence {} in {}",
                                rec.seq,
                                path.display()
                            ),
                        ));
                    }
                    continue;
                }
                source.next_seq = source.next_seq.max(record_next);
                let output_len = rec.output.len();
                if u64::try_from(output_len).unwrap_or(u64::MAX) > line_cap
                    || total_bytes.saturating_add(output_len) > queue_cap
                {
                    previous = Some(rec);
                    continue;
                }
                source.push(QueuedLine {
                    seq: rec.seq,
                    entry: LogEntry {
                        created_at: rec.created_at,
                        level: rec.level,
                        output: rec.output.clone(),
                    },
                    bytes: output_len,
                });
                total_bytes = total_bytes.saturating_add(output_len);
                previous = Some(rec);
            }
        }
        *sources_guard = sources;
        *spool_loaded = true;
        Ok(())
    }

    /// Applies authoritative `.seq` high-water marks before JSONL replay.
    fn load_seq_marks(
        paths: &[PathBuf],
        sources: &mut HashMap<String, SourceQueue>,
    ) -> std::io::Result<()> {
        for path in paths
            .iter()
            .filter(|path| path.extension().and_then(|extension| extension.to_str()) == Some("seq"))
        {
            let Some(stem) = path.file_stem().and_then(|stem| stem.to_str()) else {
                continue;
            };
            let raw = std::fs::read_to_string(path)?;
            let next_seq = raw.trim().parse::<u64>().map_err(|e| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!(
                        "invalid sequence high-water mark in {}: {e}",
                        path.display()
                    ),
                )
            })?;
            let source = sources.entry(stem.to_owned()).or_default();
            source.next_seq = source.next_seq.max(next_seq);
        }
        Ok(())
    }

    /// Enqueue without waiting for a network send. Returns `false` for an
    /// oversized line, an aggregate queue cap, a tripped source limit, or a
    /// spool persistence failure. After a spool write failure the line can
    /// remain queued in memory so a later send still has a chance to deliver it.
    pub fn enqueue(&self, source_id: &str, level: LogLevel, output: &str) -> bool {
        let mut sources = self.sources.lock().expect("log sender lock poisoned");
        let limits = self.negotiated_limits();
        let bytes = output.len();
        let line_cap = limits.max_line_bytes.min(limits.max_batch_bytes);
        if u64::try_from(bytes).unwrap_or(u64::MAX) > line_cap {
            tracing::warn!(source_id, bytes, line_cap, "dropping oversized log line");
            return false;
        }
        let total_bytes = sources
            .values()
            .fold(0usize, |total, source| total.saturating_add(source.bytes));
        let queue_cap = usize::try_from(limits.max_total_bytes).unwrap_or(usize::MAX);
        if total_bytes.saturating_add(bytes) > queue_cap {
            return false;
        }
        let source = sources.entry(source_id.to_owned()).or_default();
        if source.overflowed {
            return false;
        }
        let seq = source.next_seq;
        let Some(next_seq) = seq.checked_add(1) else {
            tracing::warn!(source_id, "dropping log line after sequence exhaustion");
            return false;
        };
        if let Err(e) = Self::persist_high_water(&self.spool_dir, source_id, next_seq) {
            tracing::warn!(source_id, error = %e, "log sequence persist failed");
            return false;
        }
        source.next_seq = next_seq;

        let record = SpoolRecord {
            seq,
            created_at: Utc::now(),
            level,
            output: output.to_owned(),
        };
        let spool_result = Self::spool_append(&self.spool_dir, self.spool_cap, source_id, &record);
        source.push(QueuedLine {
            seq,
            entry: LogEntry {
                created_at: record.created_at,
                level,
                output: record.output.clone(),
            },
            bytes,
        });
        if let Err(e) = spool_result {
            tracing::warn!(source_id, error = %e, "log spool append failed");
            return false;
        }
        true
    }

    /// Total bytes still queued across all sources.
    #[must_use]
    pub fn queued_bytes(&self) -> usize {
        self.sources
            .lock()
            .expect("log sender lock poisoned")
            .values()
            .map(|s| s.bytes)
            .sum()
    }

    /// True when a batch for `source_id` is due (head older than the flush
    /// interval).
    #[must_use]
    pub fn source_due(&self, source_id: &str) -> bool {
        self.sources
            .lock()
            .expect("log sender lock poisoned")
            .get(source_id)
            .is_some_and(|s| !s.queue.is_empty() && s.head_age() >= FLUSH_INTERVAL)
    }

    /// Send one batch for `source_id` when its head is older than the flush
    /// interval. Returns whether a send was attempted; transmission and
    /// acknowledgement failures are logged and leave unconfirmed lines queued.
    pub async fn flush_source(&self, source_id: &str) -> bool {
        !matches!(self.flush(source_id, false).await, SendOutcome::NoBatch)
    }

    /// Send every queued batch regardless of age (explicit `Flush`, shutdown).
    /// A partial acknowledgement or terminal error stops the drain so the
    /// sender never spins retrying inside one flush call.
    pub async fn flush_all(&self) {
        let ids: Vec<String> = self
            .sources
            .lock()
            .expect("log sender lock poisoned")
            .keys()
            .cloned()
            .collect();
        for id in ids {
            while self.force_flush_source(&id).await {}
        }
    }

    /// Send one batch for `source_id` ignoring the age threshold. Returns true
    /// only when the exact parked batch was fully acknowledged and its spool
    /// update succeeded. Partial and invalid acknowledgements return false.
    pub async fn force_flush_source(&self, source_id: &str) -> bool {
        matches!(self.flush(source_id, true).await, SendOutcome::Complete)
    }

    async fn flush(&self, source_id: &str, ignoring_age: bool) -> SendOutcome {
        let send_lock = {
            let sources = self.sources.lock().expect("log sender lock poisoned");
            sources
                .get(source_id)
                .map(|source| Arc::clone(&source.send_lock))
        };
        let Some(send_lock) = send_lock else {
            return SendOutcome::NoBatch;
        };
        let _send_guard = send_lock.lock().await;
        let req = if ignoring_age {
            self.take_batch_ignoring_age(source_id)
        } else {
            self.take_batch(source_id)
        };
        let Some(req) = req else {
            return SendOutcome::NoBatch;
        };
        let _restore = RestoreParked {
            sender: self,
            source_id,
        };

        match self.api.send_logs(source_id, req.clone()).await {
            Ok(resp) => {
                tracing::debug!(
                    source_id,
                    accepted = resp.accepted,
                    next_seq = resp.next_seq,
                    "log batch response received"
                );
                let confirmed = self.confirm(source_id, &req, &resp);
                match confirmed {
                    Ok(accepted) if accepted == req.seq_len => SendOutcome::Complete,
                    Ok(accepted) => {
                        tracing::debug!(
                            source_id,
                            accepted,
                            batch_len = req.seq_len,
                            "partial log acknowledgement; unconfirmed suffix restored"
                        );
                        SendOutcome::Incomplete
                    }
                    Err(e) => {
                        tracing::warn!(source_id, error = %e, "log batch confirmation failed");
                        SendOutcome::Incomplete
                    }
                }
            }
            Err(e) => {
                tracing::debug!(source_id, error = %e, "log batch send failed, keeping queue");
                self.restore(source_id);
                SendOutcome::Incomplete
            }
        }
    }

    /// The shipper loop: wakes 4x per flush interval and flushes queues whose
    /// head is at least one interval old. `remain` class on shutdown.
    pub async fn run(self: Arc<Self>, mut stop: watch::Receiver<bool>) {
        let mut ticker = tokio::time::interval(Duration::from_millis(250));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                changed = stop.changed() => {
                    if changed.is_err() || *stop.borrow() {
                        break;
                    }
                }
                _ = ticker.tick() => {
                    let ids: Vec<String> = self
                        .sources
                        .lock()
                        .expect("log sender lock poisoned")
                        .iter()
                        .filter(|(_, s)| !s.queue.is_empty() && s.head_age() >= FLUSH_INTERVAL)
                        .map(|(id, _)| id.clone())
                        .collect();
                    for id in ids {
                        self.flush_source(&id).await;
                    }
                }
            }
        }
    }

    fn take_batch(&self, source_id: &str) -> Option<LogBatchRequest> {
        let mut sources = self.sources.lock().expect("log sender lock poisoned");
        let max_batch_bytes = self.negotiated_limits().max_batch_bytes;
        let source = sources.get_mut(source_id)?;
        if source.queue.is_empty() || source.head_age() < FLUSH_INTERVAL {
            return None;
        }
        Some(Self::cut_batch(source, max_batch_bytes))
    }

    fn take_batch_ignoring_age(&self, source_id: &str) -> Option<LogBatchRequest> {
        let mut sources = self.sources.lock().expect("log sender lock poisoned");
        let max_batch_bytes = self.negotiated_limits().max_batch_bytes;
        let source = sources.get_mut(source_id)?;
        if source.queue.is_empty() {
            return None;
        }
        Some(Self::cut_batch(source, max_batch_bytes))
    }

    fn cut_batch(source: &mut SourceQueue, max_batch_bytes: u64) -> LogBatchRequest {
        debug_assert!(source.parked.is_empty());
        let batch_cap = usize::try_from(max_batch_bytes).unwrap_or(usize::MAX);
        let mut logs = Vec::new();
        let mut bytes = 0usize;
        let mut expected_seq = source.queue.front().map(|line| line.seq);
        while let Some(line) = source.queue.front() {
            if !logs.is_empty() && expected_seq != Some(line.seq) {
                break;
            }
            let cost = line.bytes.saturating_add(LINE_OVERHEAD);
            if !logs.is_empty() && bytes.saturating_add(cost) > batch_cap {
                break;
            }
            bytes = bytes.saturating_add(cost);
            logs.push(line.entry.clone());
            let line = source.queue.pop_front().expect("front checked");
            expected_seq = line.seq.checked_add(1);
            source.parked.push_back(line);
        }
        let seq_from = source.parked.front().map_or(0, |line| line.seq);
        let seq_len = u64::try_from(logs.len()).unwrap_or(u64::MAX);
        LogBatchRequest {
            seq_from,
            seq_len,
            logs,
        }
    }

    fn restore(&self, source_id: &str) {
        let mut sources = self.sources.lock().expect("log sender lock poisoned");
        let Some(source) = sources.get_mut(source_id) else {
            return;
        };
        if source.parked.is_empty() {
            return;
        }
        while let Some(line) = source.parked.pop_back() {
            source.queue.push_front(line);
        }
        source.refresh_head_clock();
    }

    fn confirm(
        &self,
        source_id: &str,
        req: &LogBatchRequest,
        resp: &libredev_agent_api::LogBatchResponse,
    ) -> Result<u64, ConfirmError> {
        let mut sources = self.sources.lock().expect("log sender lock poisoned");
        let source = sources.get_mut(source_id).ok_or_else(|| {
            ConfirmError::InvalidAcknowledgement("source disappeared during send".to_owned())
        })?;
        Self::validate_ack(source, req, resp)?;
        let accepted = usize::try_from(resp.accepted).map_err(|_| {
            ConfirmError::InvalidAcknowledgement("accepted count does not fit in memory".to_owned())
        })?;

        // Persist the high-water mark before removing any acknowledged spool
        // records. A failed write leaves the parked batch available to resend.
        let high_water = source.next_seq.max(resp.next_seq);
        Self::persist_high_water(&self.spool_dir, source_id, high_water)?;

        if resp.logs_overflowed {
            source.parked.clear();
            source.queue.clear();
            source.bytes = 0;
            source.overflowed = true;
            source.refresh_head_clock();
            Self::trim_confirmed_spool(&self.spool_dir, source_id, resp.next_seq, true)?;
            return Ok(resp.accepted);
        }

        for line in source.parked.drain(..accepted) {
            source.bytes = source.bytes.saturating_sub(line.bytes);
        }
        source.refresh_head_clock();
        Self::trim_confirmed_spool(&self.spool_dir, source_id, resp.next_seq, false)?;
        Ok(resp.accepted)
    }

    fn validate_ack(
        source: &SourceQueue,
        req: &LogBatchRequest,
        resp: &libredev_agent_api::LogBatchResponse,
    ) -> Result<(), ConfirmError> {
        let parked_len = u64::try_from(source.parked.len()).unwrap_or(u64::MAX);
        if source.parked.is_empty()
            || req.seq_len != parked_len
            || req.logs.len() != source.parked.len()
        {
            return Err(ConfirmError::InvalidAcknowledgement(
                "response does not match the parked batch length".to_owned(),
            ));
        }
        let mut expected_seq = req.seq_from;
        for (line, entry) in source.parked.iter().zip(&req.logs) {
            if line.seq != expected_seq || line.entry != *entry {
                return Err(ConfirmError::InvalidAcknowledgement(
                    "request does not match the exact parked lines".to_owned(),
                ));
            }
            expected_seq = expected_seq.checked_add(1).ok_or_else(|| {
                ConfirmError::InvalidAcknowledgement("parked sequence overflow".to_owned())
            })?;
        }
        if resp.accepted > req.seq_len {
            return Err(ConfirmError::InvalidAcknowledgement(format!(
                "accepted {} exceeds batch length {}",
                resp.accepted, req.seq_len
            )));
        }
        let accepted = usize::try_from(resp.accepted).map_err(|_| {
            ConfirmError::InvalidAcknowledgement("accepted count does not fit in memory".to_owned())
        })?;
        let expected_next = if accepted == 0 {
            req.seq_from
        } else {
            source.parked[accepted - 1]
                .seq
                .checked_add(1)
                .ok_or_else(|| {
                    ConfirmError::InvalidAcknowledgement(
                        "acknowledged sequence overflow".to_owned(),
                    )
                })?
        };
        if resp.next_seq != expected_next {
            return Err(ConfirmError::InvalidAcknowledgement(format!(
                "next_seq {} does not match accepted prefix ending at {expected_next}",
                resp.next_seq
            )));
        }
        Ok(())
    }

    fn persist_high_water(dir: &Path, source_id: &str, next_seq: u64) -> std::io::Result<()> {
        write_high_water(dir, source_id, next_seq)
    }

    fn spool_append(
        dir: &Path,
        cap: u64,
        source_id: &str,
        record: &SpoolRecord,
    ) -> std::io::Result<()> {
        append_spool(dir, cap, source_id, record)
    }

    fn trim_confirmed_spool(
        dir: &Path,
        source_id: &str,
        next_seq: u64,
        clear: bool,
    ) -> std::io::Result<()> {
        trim_spool_prefix(dir, source_id, next_seq, clear)
    }

    #[must_use]
    pub fn spool_path(&self, source_id: &str) -> PathBuf {
        spool_file_path(&self.spool_dir, source_id)
    }
}

fn spool_file_path(dir: &Path, source_id: &str) -> PathBuf {
    dir.join(format!("{source_id}.jsonl"))
}

fn high_water_path(dir: &Path, source_id: &str) -> PathBuf {
    dir.join(format!("{source_id}.seq"))
}

fn temporary_path(path: &Path) -> std::io::Result<PathBuf> {
    let name = path.file_name().ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "spool path has no file name",
        )
    })?;
    let mut temporary = name.to_os_string();
    temporary.push(".tmp");
    Ok(path.with_file_name(temporary))
}

fn atomic_write(path: &Path, contents: &[u8]) -> std::io::Result<()> {
    use std::io::Write;

    let parent = path.parent().ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "spool path has no parent")
    })?;
    std::fs::create_dir_all(parent)?;
    let temporary = temporary_path(path)?;
    let result = (|| {
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(&temporary)?;
        file.write_all(contents)?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&temporary, path)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&temporary);
    }
    result
}

fn write_high_water(dir: &Path, source_id: &str, next_seq: u64) -> std::io::Result<()> {
    atomic_write(
        &high_water_path(dir, source_id),
        format!("{next_seq}\n").as_bytes(),
    )
}

fn spool_file_paths(dir: &Path) -> std::io::Result<Vec<PathBuf>> {
    let mut paths = Vec::new();
    for entry in std::fs::read_dir(dir)? {
        let path = entry?.path();
        if path.extension().and_then(|extension| extension.to_str()) == Some("jsonl") {
            paths.push(path);
        }
    }
    Ok(paths)
}

fn append_spool(
    dir: &Path,
    cap: u64,
    source_id: &str,
    record: &SpoolRecord,
) -> std::io::Result<()> {
    use std::io::Write;

    std::fs::create_dir_all(dir)?;
    let line = serde_json::to_string(record)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    let path = spool_file_path(dir, source_id);
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)?;
    writeln!(file, "{line}")?;
    file.sync_data()?;
    drop(file);

    let paths = spool_file_paths(dir)?;
    let mut total = 0u64;
    for path in &paths {
        total = total.saturating_add(std::fs::metadata(path)?.len());
    }
    if total > cap {
        trim_spool_to_cap(dir, cap)?;
    }
    Ok(())
}

fn trim_spool_prefix(
    dir: &Path,
    source_id: &str,
    next_seq: u64,
    clear: bool,
) -> std::io::Result<()> {
    let path = spool_file_path(dir, source_id);
    if !path.exists() {
        return Ok(());
    }
    let raw = std::fs::read_to_string(&path)?;
    let kept: Vec<&str> = if clear {
        Vec::new()
    } else {
        raw.lines()
            .filter(|line| {
                serde_json::from_str::<SpoolRecord>(line).is_ok_and(|record| record.seq >= next_seq)
            })
            .collect()
    };
    let buf = if kept.is_empty() {
        String::new()
    } else {
        format!("{}\n", kept.join("\n"))
    };
    atomic_write(&path, buf.as_bytes())
}

struct SpoolLine {
    path: PathBuf,
    position: usize,
    created_at: DateTime<Utc>,
    seq: u64,
    raw: String,
    size: u64,
}

/// Drop the globally oldest spool records, keeping the newest suffix that fits
/// under `cap` across every source (the newest record is kept even alone).
fn trim_spool_to_cap(dir: &Path, cap: u64) -> std::io::Result<()> {
    let paths = spool_file_paths(dir)?;
    let mut records = Vec::new();
    for path in &paths {
        let raw = std::fs::read_to_string(path)?;
        for (position, line) in raw.lines().enumerate() {
            let Ok(record) = serde_json::from_str::<SpoolRecord>(line) else {
                continue;
            };
            records.push(SpoolLine {
                path: path.clone(),
                position,
                created_at: record.created_at,
                seq: record.seq,
                raw: line.to_owned(),
                size: u64::try_from(line.len())
                    .unwrap_or(u64::MAX)
                    .saturating_add(1),
            });
        }
    }
    records.sort_by(|a, b| {
        a.created_at
            .cmp(&b.created_at)
            .then_with(|| a.path.cmp(&b.path))
            .then_with(|| a.seq.cmp(&b.seq))
            .then_with(|| a.position.cmp(&b.position))
    });

    let mut keep = vec![false; records.len()];
    let mut total = 0u64;
    let mut kept_any = false;
    for index in (0..records.len()).rev() {
        let size = records[index].size;
        if kept_any && total.saturating_add(size) > cap {
            break;
        }
        keep[index] = true;
        kept_any = true;
        total = total.saturating_add(size);
    }

    let mut kept_by_path: HashMap<PathBuf, Vec<(usize, String)>> = HashMap::new();
    for (index, record) in records.iter().enumerate() {
        if keep[index] {
            kept_by_path
                .entry(record.path.clone())
                .or_default()
                .push((record.position, record.raw.clone()));
        }
    }
    for path in paths {
        let mut lines = kept_by_path.remove(&path).unwrap_or_default();
        lines.sort_by_key(|(position, _)| *position);
        let raw = lines
            .iter()
            .map(|(_, line)| line.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        let buf = if raw.is_empty() {
            String::new()
        } else {
            format!("{raw}\n")
        };
        atomic_write(&path, buf.as_bytes())?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::MockApi;
    use libredev_agent_api::LogBatchResponse;
    use std::sync::atomic::Ordering;

    fn temp_dir() -> PathBuf {
        std::env::temp_dir().join(format!("libredev-agent-logs-{}", uuid::Uuid::new_v4()))
    }

    #[test]
    fn enqueue_drops_beyond_queue_cap_and_oversized_lines() {
        let dir = temp_dir();
        let limits = LogLimits {
            max_batch_bytes: 4096,
            max_line_bytes: 128,
            max_total_bytes: 200,
            max_agent_logs: 100,
        };
        let sender = LogSender::new(Arc::new(MockApi::default()), limits, dir, 1 << 20);
        assert!(sender.enqueue("s", LogLevel::Info, "hello"));
        assert!(
            !sender.enqueue("s", LogLevel::Error, &"x".repeat(129)),
            "oversized lines are dropped with a warning"
        );
        assert!(sender.enqueue("s", LogLevel::Info, &"y".repeat(120)));
        assert!(
            !sender.enqueue("s", LogLevel::Info, &"z".repeat(80)),
            "queue cap must shed new lines so the server trips its own flag"
        );
    }

    #[test]
    fn spool_replay_sorts_records_and_dedups_identical_duplicates() {
        let dir = temp_dir();
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("s.jsonl"),
            concat!(
                "{\"seq\":2,\"created_at\":\"2026-01-01T00:00:00Z\",\"level\":\"info\",\"output\":\"b\"}\n",
                "{\"seq\":1,\"created_at\":\"2026-01-01T00:00:00Z\",\"level\":\"info\",\"output\":\"a\"}\n",
                "{\"seq\":1,\"created_at\":\"2026-01-01T00:00:00Z\",\"level\":\"info\",\"output\":\"a\"}\n",
            ),
        )
        .unwrap();
        let sender = LogSender::new(
            Arc::new(MockApi::default()),
            LogLimits::default(),
            dir,
            1 << 20,
        );
        sender.load_spool().expect("spool loads");
        let sources = sender.sources.lock().expect("log sender lock poisoned");
        let queue = sources.get("s").expect("source replayed");
        let seqs: Vec<u64> = queue.queue.iter().map(|line| line.seq).collect();
        assert_eq!(
            seqs,
            [1, 2],
            "records replay in sequence order, duplicates once"
        );
        assert_eq!(queue.next_seq, 3);
    }

    #[test]
    fn spool_replay_rejects_conflicting_duplicate_sequences() {
        let dir = temp_dir();
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("s.jsonl"),
            concat!(
                "{\"seq\":1,\"created_at\":\"2026-01-01T00:00:00Z\",\"level\":\"info\",\"output\":\"a\"}\n",
                "{\"seq\":1,\"created_at\":\"2026-01-01T00:00:00Z\",\"level\":\"error\",\"output\":\"b\"}\n",
            ),
        )
        .unwrap();
        let sender = LogSender::new(
            Arc::new(MockApi::default()),
            LogLimits::default(),
            dir,
            1 << 20,
        );
        let error = sender
            .load_spool()
            .expect_err("a reused sequence must fail the load");
        assert!(
            error.to_string().contains("conflicting duplicate sequence"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn spool_replay_rejects_invalid_records() {
        let dir = temp_dir();
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("s.jsonl"), "not-json\n").unwrap();
        let sender = LogSender::new(
            Arc::new(MockApi::default()),
            LogLimits::default(),
            dir,
            1 << 20,
        );
        let error = sender
            .load_spool()
            .expect_err("a corrupt spool line must fail the load");
        assert!(
            error.to_string().contains("invalid spool record"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn spool_next_seq_advances_past_records_dropped_for_size() {
        let dir = temp_dir();
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("s.jsonl"),
            "{\"seq\":7,\"created_at\":\"2026-01-01T00:00:00Z\",\"level\":\"info\",\"output\":\"far-too-long-for-the-line-cap\"}\n",
        )
        .unwrap();
        let limits = LogLimits {
            max_batch_bytes: 4096,
            max_line_bytes: 3,
            max_total_bytes: 1 << 20,
            max_agent_logs: 100,
        };
        let sender = LogSender::new(Arc::new(MockApi::default()), limits, dir, 1 << 20);
        sender.load_spool().expect("spool loads");
        let sources = sender.sources.lock().expect("log sender lock poisoned");
        let queue = sources.get("s").expect("source loaded");
        assert!(queue.queue.is_empty(), "oversized records are not replayed");
        assert_eq!(queue.next_seq, 8, "the high-water mark covers dropped seqs");
    }

    #[tokio::test(start_paused = true)]
    async fn flush_triggers_after_one_second() {
        let dir = temp_dir();
        let api = Arc::new(MockApi::default());
        let got = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let got_cb = Arc::clone(&got);
        api.set_log_response(move |req| {
            got_cb.store(req.seq_len, Ordering::SeqCst);
            LogBatchResponse {
                accepted: req.seq_len,
                next_seq: req.seq_from + req.seq_len,
                logs_length: 5,
                logs_overflowed: false,
            }
        });
        let sender = Arc::new(LogSender::new(
            api.clone(),
            LogLimits::default(),
            dir,
            1 << 20,
        ));
        let (tx, rx) = watch::channel(false);
        let handle = tokio::spawn(sender.clone().run(rx));

        sender.enqueue("src", LogLevel::Info, "line one");
        // Not yet due: less than a second old.
        tokio::time::advance(Duration::from_millis(500)).await;
        assert!(!sender.source_due("src"));
        assert_eq!(got.load(Ordering::SeqCst), 0);

        // Cross the 1s flush interval; the 250ms shipper tick fires.
        tokio::time::advance(Duration::from_millis(700)).await;
        for _ in 0..20 {
            if got.load(Ordering::SeqCst) > 0 {
                break;
            }
            tokio::task::yield_now().await;
            tokio::time::advance(Duration::from_millis(100)).await;
        }
        assert_eq!(
            got.load(Ordering::SeqCst),
            1,
            "batch shipped after the 1s flush interval"
        );
        assert_eq!(sender.queued_bytes(), 0, "queue drains on ack");

        let _ = tx.send(true);
        handle.await.unwrap();
    }

    #[tokio::test]
    async fn spool_survives_restart_and_resends_by_seq() {
        let dir = temp_dir();
        let api = Arc::new(MockApi::default());
        let sender = LogSender::new(api.clone(), LogLimits::default(), dir.clone(), 1 << 20);
        for i in 0..3 {
            sender.enqueue("boot", LogLevel::Info, &format!("line {i}"));
        }
        // Simulate a crash before any send: rebuild from the spool.
        let api2 = Arc::new(MockApi::default());
        api2.push_log_response(LogBatchResponse {
            accepted: 3,
            next_seq: 3,
            logs_length: 3,
            logs_overflowed: false,
        });
        let sender2 = LogSender::new(api2.clone(), LogLimits::default(), dir.clone(), 1 << 20);
        sender2.load_spool().unwrap();
        sender2.load_spool().unwrap();
        assert_eq!(
            sender2.queued_bytes(),
            "line 0line 1line 2".len(),
            "repeating the epoch load must not duplicate queued lines"
        );
        assert!(sender2.force_flush_source("boot").await);
        let sent = api2.take_sent_logs();
        assert_eq!(sent.len(), 1);
        let (source, req) = &sent[0];
        assert_eq!(source, "boot");
        assert_eq!((req.seq_from, req.seq_len), (0, 3));
        // Acked: spool trimmed, nothing left to replay.
        assert_eq!(
            std::fs::read_to_string(sender2.spool_path("boot")).unwrap(),
            ""
        );
        let sender3 = LogSender::new(api2.clone(), LogLimits::default(), dir, 1 << 20);
        sender3.load_spool().unwrap();
        assert_eq!(sender3.queued_bytes(), 0);

        assert!(sender3.enqueue("boot", LogLevel::Info, "after restart"));
        assert!(sender3.force_flush_source("boot").await);
        let sent = api2.take_sent_logs();
        assert_eq!(sent.len(), 1);
        let req = &sent[0].1;
        assert_eq!(
            (req.seq_from, req.seq_len),
            (3, 1),
            "an emptied spool must not reset the durable sequence"
        );
        assert_eq!(req.logs[0].output, "after restart");
    }

    #[tokio::test]
    async fn partial_ack_restores_the_unconfirmed_suffix() {
        let dir = temp_dir();
        let api = Arc::new(MockApi::default());
        let sender = LogSender::new(api.clone(), LogLimits::default(), dir, 1 << 20);
        for output in ["line 0", "line 1", "line 2"] {
            assert!(sender.enqueue("s", LogLevel::Info, output));
        }
        api.push_log_response(LogBatchResponse {
            accepted: 1,
            next_seq: 1,
            logs_length: 1,
            logs_overflowed: false,
        });

        assert!(!sender.force_flush_source("s").await);
        assert_eq!(sender.queued_bytes(), "line 1line 2".len());
        let spooled = std::fs::read_to_string(sender.spool_path("s")).unwrap();
        assert!(!spooled.contains("line 0"));
        assert!(spooled.contains("line 1"));
        assert!(spooled.contains("line 2"));

        api.push_log_response(LogBatchResponse {
            accepted: 2,
            next_seq: 3,
            logs_length: 3,
            logs_overflowed: false,
        });
        assert!(sender.force_flush_source("s").await);
        let sent = api.take_sent_logs();
        assert_eq!((sent[1].1.seq_from, sent[1].1.seq_len), (1, 2));
        let outputs: Vec<&str> = sent[1]
            .1
            .logs
            .iter()
            .map(|entry| entry.output.as_str())
            .collect();
        assert_eq!(outputs, ["line 1", "line 2"]);
        assert_eq!(sender.queued_bytes(), 0);
    }

    #[tokio::test]
    async fn invalid_ack_restores_the_exact_parked_batch() {
        for response in [
            LogBatchResponse {
                accepted: 4,
                next_seq: 4,
                logs_length: 4,
                logs_overflowed: false,
            },
            LogBatchResponse {
                accepted: 1,
                next_seq: 99,
                logs_length: 1,
                logs_overflowed: false,
            },
        ] {
            let dir = temp_dir();
            let api = Arc::new(MockApi::default());
            let sender = LogSender::new(api.clone(), LogLimits::default(), dir, 1 << 20);
            for output in ["line 0", "line 1", "line 2"] {
                assert!(sender.enqueue("s", LogLevel::Info, output));
            }
            api.push_log_response(response);

            assert!(!sender.force_flush_source("s").await);
            assert_eq!(sender.queued_bytes(), "line 0line 1line 2".len());

            assert!(sender.force_flush_source("s").await);
            let sent = api.take_sent_logs();
            assert_eq!((sent[1].1.seq_from, sent[1].1.seq_len), (0, 3));
            let outputs: Vec<&str> = sent[1]
                .1
                .logs
                .iter()
                .map(|entry| entry.output.as_str())
                .collect();
            assert_eq!(outputs, ["line 0", "line 1", "line 2"]);
        }
    }

    #[test]
    fn queue_cap_is_aggregate_across_sources() {
        let dir = temp_dir();
        let limits = LogLimits {
            max_batch_bytes: 4096,
            max_line_bytes: 128,
            max_total_bytes: 10,
            max_agent_logs: 100,
        };
        let sender = LogSender::new(Arc::new(MockApi::default()), limits, dir, 1 << 20);
        assert!(sender.enqueue("a", LogLevel::Info, "123456"));
        assert!(sender.enqueue("b", LogLevel::Info, "1234"));
        assert!(!sender.enqueue("c", LogLevel::Info, "x"));
        assert_eq!(sender.queued_bytes(), 10);
    }

    #[test]
    fn enqueue_reports_spool_failures() {
        for append_failure in [false, true] {
            let dir = temp_dir();
            if append_failure {
                std::fs::create_dir_all(&dir).unwrap();
            } else {
                std::fs::write(&dir, "not a directory").unwrap();
            }
            let sender = LogSender::new(
                Arc::new(MockApi::default()),
                LogLimits::default(),
                dir,
                1 << 20,
            );
            if append_failure {
                std::fs::create_dir(sender.spool_path("s")).unwrap();
            }

            assert!(!sender.enqueue("s", LogLevel::Info, "line"));
            assert_eq!(
                sender.queued_bytes(),
                if append_failure { "line".len() } else { 0 },
                "only an append failure leaves the in-memory line queued"
            );
        }
    }

    #[tokio::test]
    async fn negotiated_batch_cap_applies_to_enqueue_and_replay() {
        let dir = temp_dir();
        let loose = LogLimits {
            max_batch_bytes: 128,
            max_line_bytes: 128,
            max_total_bytes: 1024,
            max_agent_logs: 100,
        };
        let sender = LogSender::new(Arc::new(MockApi::default()), loose, dir.clone(), 1 << 20);
        assert!(sender.enqueue("s", LogLevel::Info, "long"));
        assert!(sender.enqueue("s", LogLevel::Info, "ok"));

        let strict = LogLimits {
            max_batch_bytes: 2,
            max_line_bytes: 3,
            max_total_bytes: 1024,
            max_agent_logs: 100,
        };
        let api = Arc::new(MockApi::default());
        let replayed = LogSender::new(api.clone(), strict, dir, 1 << 20);
        replayed.load_spool().unwrap();
        assert_eq!(replayed.queued_bytes(), "ok".len());
        assert!(!replayed.enqueue("s", LogLevel::Info, "abc"));
        assert!(replayed.enqueue("s", LogLevel::Info, "xy"));

        assert!(replayed.force_flush_source("s").await);
        assert!(replayed.force_flush_source("s").await);
        let sent = api.take_sent_logs();
        assert_eq!(sent.len(), 2);
        assert_eq!((sent[0].1.seq_from, sent[0].1.seq_len), (1, 1));
        assert_eq!(sent[0].1.logs[0].output, "ok");
        assert_eq!((sent[1].1.seq_from, sent[1].1.seq_len), (2, 1));
        assert_eq!(sent[1].1.logs[0].output, "xy");
    }

    #[tokio::test]
    async fn limit_updates_retain_existing_lines_and_cap_new_enqueues() {
        let dir = temp_dir();
        let loose = LogLimits {
            max_batch_bytes: 128,
            max_line_bytes: 128,
            max_total_bytes: 1024,
            max_agent_logs: 100,
        };
        let api = Arc::new(MockApi::default());
        let sender = LogSender::new(api.clone(), loose, dir, 1 << 20);
        assert!(sender.enqueue("s", LogLevel::Info, "old"));

        sender.set_limits(LogLimits {
            max_batch_bytes: 2,
            max_line_bytes: 3,
            max_total_bytes: 2,
            max_agent_logs: 100,
        });
        assert!(
            !sender.enqueue("s", LogLevel::Info, "x"),
            "existing bytes count against a lowered aggregate cap"
        );
        assert!(
            sender.force_flush_source("s").await,
            "limit updates must not discard an existing line"
        );
        assert!(!sender.enqueue("s", LogLevel::Info, "abc"));
        assert!(sender.enqueue("s", LogLevel::Info, "xy"));
        assert!(sender.force_flush_source("s").await);

        let sent = api.take_sent_logs();
        assert_eq!(sent.len(), 2);
        assert_eq!((sent[0].1.seq_from, sent[0].1.seq_len), (0, 1));
        assert_eq!(sent[0].1.logs[0].output, "old");
        assert_eq!((sent[1].1.seq_from, sent[1].1.seq_len), (1, 1));
        assert_eq!(sent[1].1.logs[0].output, "xy");
    }

    #[test]
    fn spool_cap_is_aggregate_and_drops_the_oldest_source() {
        let dir = temp_dir();
        let sender = LogSender::new(Arc::new(MockApi::default()), LogLimits::default(), dir, 300);
        assert!(sender.enqueue("a", LogLevel::Info, "old-line"));
        for i in 0..8 {
            assert!(sender.enqueue("b", LogLevel::Info, &format!("new-{i}-{}", "x".repeat(40)),));
        }

        let a = std::fs::read_to_string(sender.spool_path("a")).unwrap();
        let b = std::fs::read_to_string(sender.spool_path("b")).unwrap();
        assert!(
            !a.contains("old-line"),
            "oldest records are dropped globally"
        );
        assert!(a.len() + b.len() <= 300, "spool files share one cap");
    }

    #[test]
    fn spool_cap_drops_oldest() {
        let dir = temp_dir();
        let sender = LogSender::new(
            Arc::new(MockApi::default()),
            LogLimits::default(),
            dir.clone(),
            200,
        );
        for i in 0..50 {
            sender.enqueue(
                "s",
                LogLevel::Info,
                &format!("filler-{i:04}-{}", "z".repeat(50)),
            );
        }
        let raw = std::fs::read_to_string(sender.spool_path("s")).unwrap();
        assert!(
            raw.len() as u64 <= 200 + 200,
            "spool kept near the cap: {}",
            raw.len()
        );
        assert!(raw.contains("filler-0049"), "newest records survive");
        assert!(!raw.contains("filler-0000"), "oldest records are dropped");
    }
}
