//! Process-wide logging initialization (spec 17 section 2.5).
//!
//! One `tracing-subscriber` registry with an `EnvFilter`, exactly one format
//! (human or JSON), and exactly one destination (stderr or the optional file).
//! Both formats are built on the [`crate::redact`] rules so no secret can reach
//! an encoder no matter which layer wrote it. `LogFormat::Auto` picks human when
//! stderr is a TTY, JSON otherwise.
//!
//! JSON field contract (stable API): `timestamp` (RFC3339, microseconds),
//! `level`, `target`, `message`, `span_id` when inside a span, plus every
//! event field. All top-level keys share one ascending lexicographic `String`
//! ordering, independent of `serde_json` feature unification. Fields whose name
//! matches a redaction rule ([`crate::redact::is_sensitive_field`]) are replaced
//! with `[redacted]`; all string values pass through the logging redaction
//! boundary (PEM blocks plus [`crate::redact::scrub_text`]) so private keys,
//! tokens, and credentials embedded in prose, errors, and Debug output are
//! removed. Trace/span correlation ids for response headers come from
//! [`crate::tracing_setup::current_trace_ids`] when the `otel` feature is on.

use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};

use serde_json::{Map, Value};
use tracing::field::{Field, Visit};
use tracing_subscriber::fmt::FmtContext;
use tracing_subscriber::fmt::MakeWriter;
use tracing_subscriber::fmt::format::{FormatEvent, FormatFields, Writer};
use tracing_subscriber::fmt::writer::EitherWriter;
use tracing_subscriber::registry::{self, LookupSpan};
use tracing_subscriber::{EnvFilter, fmt, layer::SubscriberExt};

/// Default active-file threshold, matching the reference file sink's five MiB
/// rotation policy. A single oversized event is kept intact rather than being
/// split into invalid JSON or human lines.
pub const DEFAULT_FILE_LOG_MAX_BYTES: u64 = 5 * 1024 * 1024;
/// Default number of rotated files retained in addition to the active file.
pub const DEFAULT_FILE_LOG_MAX_BACKUPS: usize = 1;

/// Format selection, mapped from `--log-format human|json`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LogFormat {
    /// Human to a TTY, JSON otherwise.
    #[default]
    Auto,
    /// Compact, for terminals.
    Human,
    /// One JSON object per line with the stable field names.
    Json,
}

impl LogFormat {
    /// Resolve `Auto` against whether stderr is a terminal.
    #[must_use]
    pub fn resolve(self) -> Self {
        match self {
            Self::Auto => {
                if std::io::stderr().is_terminal() {
                    Self::Human
                } else {
                    Self::Json
                }
            }
            explicit => explicit,
        }
    }
}

impl std::str::FromStr for LogFormat {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "human" => Ok(Self::Human),
            "json" => Ok(Self::Json),
            "auto" | "" => Ok(Self::Auto),
            other => Err(format!(
                "unknown log format {other:?}, expected human or json"
            )),
        }
    }
}

/// Parameters for [`init`].
#[derive(Clone, Default)]
pub struct LogOptions {
    /// `EnvFilter` directives (e.g. `info,libredev_server=debug`).
    /// Falls back to `LIBREDEV_LOG_FILTER`, then `RUST_LOG`, then `info`.
    pub filter: Option<String>,
    /// Format choice.
    pub format: LogFormat,
    /// Optional regular file destination. `None` preserves the stderr sink.
    pub file: Option<PathBuf>,
}

impl std::fmt::Debug for LogOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // A path can contain private directory names or credential-like text;
        // retain only whether a destination was configured.
        let file = self.file.as_ref().map(|_| "[configured]");
        f.debug_struct("LogOptions")
            .field("filter", &self.filter)
            .field("format", &self.format)
            .field("file", &file)
            .finish()
    }
}

impl LogOptions {
    /// Options with an explicit filter directive string.
    #[must_use]
    pub fn with_filter(mut self, filter: impl Into<String>) -> Self {
        self.filter = Some(filter.into());
        self
    }

    /// Options with an explicit format.
    #[must_use]
    pub fn with_format(mut self, format: LogFormat) -> Self {
        self.format = format;
        self
    }

    /// Options with an explicit file destination.
    #[must_use]
    pub fn with_file(mut self, path: impl Into<PathBuf>) -> Self {
        self.file = Some(path.into());
        self
    }

    /// Read `LIBREDEV_LOG_FILTER` (preferred) or `RUST_LOG`,
    /// `LIBREDEV_LOG_FORMAT`, and `LIBREDEV_LOG_FILE`.
    #[must_use]
    pub fn from_env() -> Self {
        let filter = std::env::var("LIBREDEV_LOG_FILTER")
            .or_else(|_| std::env::var("RUST_LOG"))
            .ok()
            .filter(|s| !s.is_empty());
        let format = std::env::var("LIBREDEV_LOG_FORMAT")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or_default();
        let file = std::env::var_os("LIBREDEV_LOG_FILE").map(PathBuf::from);
        Self { filter, format, file }
    }

    pub(crate) fn env_filter(&self) -> EnvFilter {
        if let Some(directives) = &self.filter {
            return EnvFilter::try_new(directives).unwrap_or_else(|_| EnvFilter::new("info"));
        }
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"))
    }
}

/// Redacting event formatter shared by both output modes. Collects the event
/// into a `serde_json::Map`, applies the crate redaction rules, then renders
/// one JSON line or one compact human line.
#[derive(Debug, Clone, Copy)]
pub struct RedactingFormat {
    /// Human text instead of JSON lines.
    human: bool,
}

impl RedactingFormat {
    /// JSON lines with the stable field contract.
    #[must_use]
    pub const fn json() -> Self {
        Self { human: false }
    }

    /// Compact `timestamp level target: message k=v` lines.
    #[must_use]
    pub const fn human() -> Self {
        Self { human: true }
    }
}

/// Remove private-key PEM blocks even when they occur in an otherwise
/// non-sensitive message field. The shared redactor intentionally handles
/// field names and token/URL shapes; this additional boundary prevents a PEM
/// payload from bypassing those rules merely because its field was named
/// `pem`, `detail`, or `message`.
fn scrub_pem(text: &str) -> String {
    const BEGIN: &str = "-----BEGIN ";
    const MARKER: &str = "-----";
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(begin) = rest.find(BEGIN) {
        let header_start = begin + BEGIN.len();
        let Some(header_end_relative) = rest[header_start..].find(MARKER) else {
            if rest[begin..].contains("PRIVATE KEY") {
                out.push_str(&rest[..begin]);
                out.push_str(crate::redact::REDACTED);
                return out;
            }
            out.push_str(rest);
            return out;
        };
        let header_end = header_start + header_end_relative + MARKER.len();
        let header = &rest[begin..header_end];
        if !header.contains("PRIVATE KEY") {
            out.push_str(&rest[..header_end]);
            rest = &rest[header_end..];
            continue;
        }

        out.push_str(&rest[..begin]);
        let end_marker = header.replacen("BEGIN", "END", 1);
        if let Some(end_relative) = rest[header_end..].find(end_marker.as_str()) {
            let end = header_end + end_relative + end_marker.len();
            out.push_str(crate::redact::REDACTED);
            rest = &rest[end..];
        } else {
            // An unterminated private-key block is still secret material. Do
            // not emit its body or any following private payload.
            out.push_str(crate::redact::REDACTED);
            return out;
        }
    }
    out.push_str(rest);
    out
}

/// Scrub sensitive query parameters only inside URL-like strings. Userinfo
/// credentials are handled by the shared redactor; this closes the separate
/// `?access_token=...`/`&api_key=...` path without hiding ordinary parameters.
fn scrub_url_query_credentials(text: &str) -> String {
    let lower = text.to_ascii_lowercase();
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0;
    let mut search = 0;
    while let Some(relative_scheme) = lower[search..].find("://") {
        let scheme_end = search + relative_scheme + 3;
        let run_end = lower[scheme_end..]
            .find(|c: char| {
                c.is_whitespace() || matches!(c, '"' | '\'' | ']' | '}' | ')' | ',')
            })
            .map_or(text.len(), |offset| scheme_end + offset);
        if let Some(query_relative) = lower[scheme_end..run_end].find('?') {
            let query_start = scheme_end + query_relative + 1;
            let mut parameter_start = query_start;
            while parameter_start < run_end {
                let parameter_end = lower[parameter_start..run_end]
                    .find('&')
                    .map_or(run_end, |offset| parameter_start + offset);
                if let Some(equals_relative) =
                    lower[parameter_start..parameter_end].find('=')
                {
                    let equals = parameter_start + equals_relative;
                    let name = text[parameter_start..equals].trim();
                    if crate::redact::is_sensitive_field(name) {
                        out.push_str(&text[cursor..equals + 1]);
                        out.push_str(crate::redact::REDACTED);
                        cursor = parameter_end;
                    }
                }
                if parameter_end == run_end {
                    break;
                }
                parameter_start = parameter_end + 1;
            }
        }
        search = run_end;
    }
    out.push_str(&text[cursor..]);
    out
}

fn scrub_log_text(text: &str) -> String {
    let without_pem = scrub_pem(text);
    let without_query_credentials = scrub_url_query_credentials(&without_pem);
    crate::redact::scrub_text(&without_query_credentials)
}

/// Collects event fields into a JSON object; values pass through redaction
/// as they arrive so no raw value is ever held beyond this visitor.
struct RedactingVisitor<'a> {
    fields: &'a mut Map<String, Value>,
}

impl RedactingVisitor<'_> {
    fn insert(&mut self, key: &str, value: Value) {
        let key = key.to_owned();
        if crate::redact::is_sensitive_field(&key) {
            if !value.is_null() {
                self.fields
                    .insert(key, Value::String(crate::redact::REDACTED.to_owned()));
            }
            return;
        }
        self.fields.insert(key, value);
    }
}

impl Visit for RedactingVisitor<'_> {
    fn record_str(&mut self, field: &Field, value: &str) {
        self.insert(
            field.name(),
            Value::String(scrub_log_text(value)),
        );
    }

    fn record_bool(&mut self, field: &Field, value: bool) {
        self.insert(field.name(), Value::Bool(value));
    }

    fn record_i64(&mut self, field: &Field, value: i64) {
        self.insert(field.name(), Value::from(value));
    }

    fn record_u64(&mut self, field: &Field, value: u64) {
        self.insert(field.name(), Value::from(value));
    }

    fn record_f64(&mut self, field: &Field, value: f64) {
        let out = serde_json::Number::from_f64(value)
            .map_or_else(|| Value::String(format!("{value}")), Value::Number);
        self.insert(field.name(), out);
    }

    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        // The message field lands here too; Debug output of arbitrary payloads
        // is scrubbed so secrets in error chains cannot reach the sink.
        self.insert(
            field.name(),
            Value::String(scrub_log_text(&format!("{value:?}"))),
        );
    }
}

impl<S, N> FormatEvent<S, N> for RedactingFormat
where
    S: tracing::Subscriber + for<'a> LookupSpan<'a>,
    N: for<'a> FormatFields<'a> + 'static,
{
    fn format_event(
        &self,
        ctx: &FmtContext<'_, S, N>,
        mut writer: Writer<'_>,
        event: &tracing::Event<'_>,
    ) -> std::fmt::Result {
        let mut fields = Map::new();
        // The event message is visited as the field named "message" (same
        // mechanism tracing-subscriber's own formatters rely on).
        event.record(&mut RedactingVisitor {
            fields: &mut fields,
        });
        let meta = event.metadata();

        let timestamp = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Micros, true);
        let level = meta.level().as_str().to_ascii_lowercase();
        let message = fields.remove("message").map_or_default(|v| match v {
            Value::String(s) => s,
            other => other.to_string(),
        });
        let span_id = ctx
            .parent_span()
            .map(|span| format!("{:016x}", span.id().into_u64()));

        if self.human {
            let mut line = format!("{timestamp} {level} {}: {message}", meta.target());
            for (key, value) in &fields {
                let rendered = match value {
                    Value::String(s) if !s.contains(' ') => s.clone(),
                    Value::String(s) => format!("\"{s}\""),
                    other => other.to_string(),
                };
                line.push(' ');
                line.push_str(key);
                line.push('=');
                line.push_str(&rendered);
            }
            if let Some(id) = span_id {
                line.push_str(" span_id=");
                line.push_str(&id);
            }
            writeln!(writer, "{line}")
        } else {
            let mut doc = BTreeMap::new();
            doc.insert("timestamp".into(), Value::String(timestamp));
            doc.insert("level".into(), Value::String(level));
            doc.insert("target".into(), Value::String(meta.target().to_owned()));
            doc.insert("message".into(), Value::String(message));
            if let Some(id) = span_id {
                doc.insert("span_id".into(), Value::String(id));
            }
            for (key, value) in fields {
                doc.insert(key, value);
            }
            // Collect in explicit key order before constructing serde_json::Map:
            // preserve_order then retains this order, while its default BTreeMap
            // backend independently applies the same ordering.
            let doc: Map<String, Value> = doc.into_iter().collect();
            writeln!(writer, "{}", Value::Object(doc))
        }
    }
}

/// A credential-safe file initialization or I/O error.
///
/// The configured path and any operating-system error text are deliberately
/// omitted: paths can themselves contain credentials or private directory
/// names. The operation and `ErrorKind` are enough for an operator to diagnose
/// the failure without disclosing either.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LogFileError {
    operation: &'static str,
    kind: std::io::ErrorKind,
}

impl LogFileError {
    fn new(operation: &'static str, kind: std::io::ErrorKind) -> Self {
        Self { operation, kind }
    }

    fn into_io(self) -> std::io::Error {
        std::io::Error::new(self.kind, self.to_string())
    }
}

impl std::fmt::Display for LogFileError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "configured log file {} failed ({:?})",
            self.operation, self.kind
        )
    }
}

impl std::error::Error for LogFileError {}

/// Error returned while installing the process-wide subscriber.
#[derive(Debug, thiserror::Error)]
pub enum LogInitError {
    /// The configured file could not be opened or validated.
    #[error("failed to initialize the configured log file: {0}")]
    LogFile(#[from] LogFileError),
    /// Another subscriber was already installed.
    #[error(transparent)]
    Subscriber(#[from] tracing::subscriber::SetGlobalDefaultError),
}

#[cfg(unix)]
fn restrict_file_permissions(file: &File) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;

    file.set_permissions(std::fs::Permissions::from_mode(0o600))
}

#[cfg(not(unix))]
fn restrict_file_permissions(_file: &File) -> std::io::Result<()> {
    Ok(())
}

/// Open the active file and enforce the regular-file and permission contract.
/// `create_new` is used after rotation so an external writer cannot silently
/// append to a file that appeared between the rename and the new open.
fn open_active(path: &Path, create_new: bool) -> Result<(File, u64), LogFileError> {
    if path.as_os_str().is_empty() {
        return Err(LogFileError::new(
            "open",
            std::io::ErrorKind::InvalidInput,
        ));
    }
    match std::fs::metadata(path) {
        Ok(metadata) if !metadata.is_file() => {
            return Err(LogFileError::new(
                "open",
                std::io::ErrorKind::InvalidInput,
            ));
        }
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(LogFileError::new("inspect", error.kind())),
    }
    let mut options = OpenOptions::new();
    options
        .read(true)
        .write(true)
        .append(true)
        .create(!create_new)
        .create_new(create_new);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let file = options
        .open(path)
        .map_err(|error| LogFileError::new("open", error.kind()))?;
    let metadata = file
        .metadata()
        .map_err(|error| LogFileError::new("inspect", error.kind()))?;
    if !metadata.file_type().is_file() {
        return Err(LogFileError::new(
            "open",
            std::io::ErrorKind::InvalidInput,
        ));
    }
    restrict_file_permissions(&file)
        .map_err(|error| LogFileError::new("set permissions", error.kind()))?;
    Ok((file, metadata.len()))
}

struct FileState {
    path: PathBuf,
    file: File,
    len: u64,
    max_bytes: u64,
    max_backups: usize,
    broken: bool,
    closed: bool,
}

impl FileState {
    fn backup_path(&self, index: usize) -> PathBuf {
        let mut name = self.path.as_os_str().to_os_string();
        name.push(format!(".{index}"));
        PathBuf::from(name)
    }

    fn flush(&mut self) -> Result<(), LogFileError> {
        self.file
            .flush()
            .map_err(|error| LogFileError::new("flush", error.kind()))
    }

    fn shutdown(&mut self) -> Result<(), LogFileError> {
        if self.closed {
            return Ok(());
        }
        self.flush()?;
        self.file
            .sync_all()
            .map_err(|error| LogFileError::new("sync", error.kind()))?;
        self.closed = true;
        Ok(())
    }

    /// Rotate before an event that would cross the threshold. The complete
    /// event is never split: an individual event larger than `max_bytes` is
    /// written intact to an empty active file.
    fn rotate(&mut self) -> Result<(), LogFileError> {
        self.flush()?;

        // Remove the oldest backup first, then shift the remaining backups.
        let oldest = self.backup_path(self.max_backups);
        match std::fs::remove_file(&oldest) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(LogFileError::new("rotate", error.kind())),
        }
        for index in (1..self.max_backups).rev() {
            let source = self.backup_path(index);
            let destination = self.backup_path(index + 1);
            match std::fs::rename(&source, &destination) {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(LogFileError::new("rotate", error.kind())),
            }
        }

        let first_backup = self.backup_path(1);
        std::fs::rename(&self.path, &first_backup)
            .map_err(|error| LogFileError::new("rotate", error.kind()))?;
        let new_file = match open_active(&self.path, true) {
            Ok((file, _)) => file,
            Err(error) => {
                // The old contents are safely in the first backup. Remove a
                // partially created active file, then restore the old pathname
                // when possible. If restoration fails, refuse further writes
                // instead of silently writing to an unnamed backup descriptor.
                let _ = std::fs::remove_file(&self.path);
                if std::fs::rename(&first_backup, &self.path).is_err() {
                    self.broken = true;
                }
                return Err(error);
            }
        };
        self.file = new_file;
        self.len = 0;
        Ok(())
    }

    fn write_all(&mut self, buf: &[u8]) -> Result<(), LogFileError> {
        if self.closed || self.broken {
            return Err(LogFileError::new("write", std::io::ErrorKind::Other));
        }
        if buf.is_empty() {
            return self.flush();
        }
        let incoming = u64::try_from(buf.len()).unwrap_or(u64::MAX);
        if self.len > 0 && self.len.saturating_add(incoming) > self.max_bytes {
            self.rotate()?;
        }
        if let Err(error) = std::io::Write::write_all(&mut self.file, buf) {
            self.broken = true;
            return Err(LogFileError::new("write", error.kind()));
        }
        self.len = self.len.saturating_add(incoming);
        if let Err(error) = self.file.flush() {
            self.broken = true;
            return Err(LogFileError::new("flush", error.kind()));
        }
        Ok(())
    }
}

impl Drop for FileState {
    fn drop(&mut self) {
        // Every event is already flushed. This is a final best-effort flush
        // for embedders that drop a non-global subscriber during shutdown;
        // Drop cannot report an error, so explicit `shutdown` is available.
        let _ = self.file.flush();
    }
}

/// A cloneable, mutex-protected file [`MakeWriter`].
///
/// Events are formatted by [`RedactingFormat`] before they reach this writer.
/// A complete formatted event is written while holding one mutex and flushed
/// before the write returns, preserving line integrity across threads in this
/// process.
#[derive(Clone)]
pub struct FileWriter {
    state: Arc<Mutex<FileState>>,
}

impl std::fmt::Debug for FileWriter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Do not derive Debug: the path can contain private or credential-like
        // directory names and must not become a log field.
        f.write_str("FileWriter { .. }")
    }
}

impl FileWriter {
    /// Open a file with the default five MiB/one-backup rotation policy.
    ///
    /// # Errors
    ///
    /// Returns a credential-safe error if the path is empty, is not a regular
    /// file, cannot be opened, or cannot be given restrictive permissions.
    pub fn new(path: impl AsRef<Path>) -> Result<Self, LogFileError> {
        Self::with_rotation(
            path,
            DEFAULT_FILE_LOG_MAX_BYTES,
            DEFAULT_FILE_LOG_MAX_BACKUPS,
        )
    }

    /// Open a file with explicit rotation limits, primarily for embedders and
    /// tests that need a small bounded rotation window.
    ///
    /// # Errors
    ///
    /// Returns an error for zero limits or an unusable path. No parent
    /// directories are created implicitly.
    pub fn with_rotation(
        path: impl AsRef<Path>,
        max_bytes: u64,
        max_backups: usize,
    ) -> Result<Self, LogFileError> {
        if max_bytes == 0 || max_backups == 0 {
            return Err(LogFileError::new(
                "configure",
                std::io::ErrorKind::InvalidInput,
            ));
        }
        let path = path.as_ref().to_path_buf();
        let (file, len) = open_active(&path, false)?;
        Ok(Self {
            state: Arc::new(Mutex::new(FileState {
                path,
                file,
                len,
                max_bytes,
                max_backups,
                broken: false,
                closed: false,
            })),
        })
    }

    /// Flush the active file without closing it.
    ///
    /// # Errors
    ///
    /// Returns a sanitized error if the file or its mutex is unavailable.
    pub fn flush(&self) -> Result<(), LogFileError> {
        let mut state = lock_state(&self.state)?;
        state.flush()
    }

    /// Flush and sync the active file, then refuse subsequent writes.
    ///
    /// This is the explicit shutdown operation for embedders. The process-wide
    /// subscriber normally remains alive until process exit; its per-event
    /// flushes mean there is no userspace backlog at that point.
    ///
    /// # Errors
    ///
    /// Returns a sanitized flush or sync error. The file is marked closed only
    /// after both operations succeed.
    pub fn shutdown(&self) -> Result<(), LogFileError> {
        let mut state = lock_state(&self.state)?;
        state.shutdown()
    }
}

fn lock_state(
    state: &Arc<Mutex<FileState>>,
) -> Result<MutexGuard<'_, FileState>, LogFileError> {
    state
        .lock()
        .map_err(|_| LogFileError::new("lock", std::io::ErrorKind::Other))
}

/// The per-event handle returned by [`FileWriter`].
pub struct FileHandle {
    state: Arc<Mutex<FileState>>,
}

impl std::fmt::Debug for FileHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("FileHandle { .. }")
    }
}

impl std::io::Write for FileHandle {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.write_all(buf)?;
        Ok(buf.len())
    }

    fn write_all(&mut self, buf: &[u8]) -> std::io::Result<()> {
        lock_state(&self.state)
            .and_then(|mut state| state.write_all(buf))
            .map_err(LogFileError::into_io)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        lock_state(&self.state)
            .and_then(|mut state| state.flush())
            .map_err(LogFileError::into_io)
    }
}

impl<'a> MakeWriter<'a> for FileWriter {
    type Writer = FileHandle;

    fn make_writer(&'a self) -> Self::Writer {
        FileHandle {
            state: Arc::clone(&self.state),
        }
    }
}

/// One and only one logging destination: stderr by default, or the configured
/// file. This enum avoids a tee and makes accidental duplicate output
/// impossible in the initialization paths.
pub(crate) enum LogWriter {
    Stderr,
    File(FileWriter),
}

impl<'a> MakeWriter<'a> for LogWriter {
    type Writer = EitherWriter<std::io::Stderr, FileHandle>;

    fn make_writer(&'a self) -> Self::Writer {
        match self {
            Self::Stderr => EitherWriter::A(std::io::stderr()),
            Self::File(writer) => EitherWriter::B(writer.make_writer()),
        }
    }
}

pub(crate) fn make_writer(options: &LogOptions) -> Result<LogWriter, LogFileError> {
    match options.file.as_deref() {
        Some(path) => FileWriter::new(path).map(LogWriter::File),
        None => Ok(LogWriter::Stderr),
    }
}

pub(crate) fn redacting_format(format: LogFormat) -> RedactingFormat {
    match format.resolve() {
        LogFormat::Human => RedactingFormat::human(),
        _ => RedactingFormat::json(),
    }
}

/// Install the global subscriber with a redacting encoder.
///
/// Idempotent-friendly wrappers should call this once per process; a second
/// call returns an error rather than panicking. A configured file is opened
/// and validated before the global subscriber is installed; no database or
/// exporter work is needed to discover an invalid path.
///
/// # Errors
///
/// Returns an error if the file cannot be initialized or a global default
/// subscriber is already installed.
pub fn init(options: &LogOptions) -> Result<(), LogInitError> {
    // Open the file first so an invalid path fails before any other boot work.
    let writer = make_writer(options)?;
    let base = registry::Registry::default().with(options.env_filter());
    let layer = fmt::layer()
        .event_format(redacting_format(options.format))
        .with_writer(writer);
    tracing::subscriber::set_global_default(base.with(layer))?;
    Ok(())
}

/// An in-memory [`MakeWriter`] capturing formatted lines, for tests in this
/// and other lanes that must assert on log output without touching stderr.
#[derive(Clone, Default)]
pub struct BufferWriter(Arc<Mutex<Vec<u8>>>);

impl BufferWriter {
    /// A new empty buffer.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Everything written so far, as a string.
    ///
    /// # Panics
    ///
    /// Panics if the log buffer lock is poisoned.
    #[must_use]
    pub fn contents(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().expect("log buffer lock")).into_owned()
    }
}

/// The writer half handed out by [`BufferWriter`] per `MakeWriter` call.
#[derive(Clone)]
pub struct BufferHandle(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for BufferHandle {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().expect("log buffer lock").write(buf)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> MakeWriter<'a> for BufferWriter {
    type Writer = BufferHandle;

    fn make_writer(&'a self) -> Self::Writer {
        BufferHandle(Arc::clone(&self.0))
    }
}

/// Build a throwaway subscriber writing redacted lines into `buf` with every
/// level enabled. For tests in any lane; never installed globally.
#[must_use]
pub fn test_subscriber(buf: &BufferWriter) -> impl tracing::Subscriber + Send + Sync + 'static {
    registry::Registry::default()
        .with(EnvFilter::new("trace"))
        .with(
            fmt::layer()
                .event_format(RedactingFormat::json())
                .with_writer(buf.clone()),
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TestDir {
        path: PathBuf,
    }

    impl TestDir {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "libredev-logging-test-{}",
                uuid::Uuid::new_v4()
            ));
            std::fs::create_dir(&path).expect("create logging test directory");
            Self { path }
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }

    fn file_subscriber(
        writer: &FileWriter,
        format: RedactingFormat,
    ) -> impl tracing::Subscriber + Send + Sync + 'static {
        registry::Registry::default()
            .with(EnvFilter::new("trace"))
            .with(
                fmt::layer()
                    .event_format(format)
                    .with_writer(writer.clone()),
            )
    }

    fn assert_top_level_key_order(line: &str, keys: &[&str]) {
        let doc: Value = serde_json::from_str(line).expect("valid JSON log line");
        let object = doc.as_object().expect("JSON log object");
        assert_eq!(object.len(), keys.len(), "unexpected or missing keys: {line}");

        // Rebuild the raw line in the required order rather than comparing
        // parsed maps: map equality ignores order, and iteration order depends
        // on serde_json's preserve_order representation.
        let mut expected = String::from("{");
        for (index, key) in keys.iter().enumerate() {
            if index > 0 {
                expected.push(',');
            }
            expected.push_str(&serde_json::to_string(key).expect("serialize key"));
            expected.push(':');
            let value = object
                .get(*key)
                .unwrap_or_else(|| panic!("missing key {key:?} in {line}"));
            expected.push_str(&serde_json::to_string(value).expect("serialize value"));
        }
        expected.push('}');
        assert_eq!(line, expected, "wrong top-level JSON key order");
    }

    #[test]
    fn format_parses_contract_values() {
        assert_eq!("human".parse::<LogFormat>().unwrap(), LogFormat::Human);
        assert_eq!("JSON".parse::<LogFormat>().unwrap(), LogFormat::Json);
        assert_eq!("auto".parse::<LogFormat>().unwrap(), LogFormat::Auto);
        assert!("yaml".parse::<LogFormat>().is_err());
        assert_ne!(LogFormat::Auto.resolve(), LogFormat::Auto);
    }

    #[test]
    fn options_builders_and_env() {
        let path = PathBuf::from("operator-selected.log");
        let opts = LogOptions::default()
            .with_filter("debug")
            .with_format(LogFormat::Json)
            .with_file(path.as_path());
        assert_eq!(opts.filter.as_deref(), Some("debug"));
        assert_eq!(opts.format, LogFormat::Json);
        assert_eq!(opts.file.as_deref(), Some(path.as_path()));
        // Must not panic on malformed directives.
        let _ = LogOptions::default().with_filter("!!!bad").env_filter();
        let _ = LogOptions::from_env();
    }

    #[test]
    fn destination_selection_defaults_to_stderr_and_uses_file_exclusively() {
        let options = LogOptions::default();
        assert!(options.file.is_none());
        assert!(matches!(
            make_writer(&options).expect("stderr needs no file initialization"),
            LogWriter::Stderr
        ));

        let dir = TestDir::new();
        let path = dir.path.join("selected.log");
        let options = LogOptions::default().with_file(path.as_path());
        assert!(matches!(
            make_writer(&options).expect("file needs initialization"),
            LogWriter::File(_)
        ));
    }

    #[test]
    fn json_lines_carry_contract_fields_and_redact() {
        let buf = BufferWriter::new();
        let subscriber = test_subscriber(&buf);
        tracing::subscriber::with_default(subscriber, || {
            tracing::info!(
                password = "hunter2",
                provisioner_psk = "ldv_ps_0123456789ab_deadbeef",
                request_id = "01JABC",
                duration_ms = 12u64,
                ok = true,
                "workspace started"
            );
        });
        let out = buf.contents();
        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(lines.len(), 1, "one JSON object per event: {out:?}");
        let doc: serde_json::Value = serde_json::from_str(lines[0]).unwrap();
        assert_eq!(doc["level"], "info");
        assert_eq!(doc["target"], "libredev_common::logging::tests");
        assert_eq!(doc["message"], "workspace started");
        assert_eq!(doc["request_id"], "01JABC");
        assert_eq!(doc["duration_ms"], 12);
        assert_eq!(doc["ok"], true);
        assert_eq!(doc["password"], crate::redact::REDACTED);
        assert_eq!(doc["provisioner_psk"], crate::redact::REDACTED);
        assert!(
            !out.contains("hunter2") && !out.contains("deadbeef"),
            "secret leaked to sink: {out}"
        );
        // RFC3339 microsecond timestamp.
        let ts = doc["timestamp"].as_str().unwrap();
        chrono::DateTime::parse_from_rfc3339(ts).expect("timestamp is RFC3339");
        assert!(ts.contains('.'), "microseconds expected in {ts}");
    }

    #[test]
    fn json_key_order_is_explicit_with_nested_and_sensitive_fields() {
        let nested = std::collections::BTreeMap::from([
            ("token", "ldv_at_0123456789ab_deadbeef"),
            ("label", "visible"),
        ]);
        let buf = BufferWriter::new();
        let subscriber = test_subscriber(&buf);
        tracing::subscriber::with_default(subscriber, || {
            let span = tracing::info_span!("ordering");
            let _guard = span.enter();
            tracing::info!(
                zeta = "last",
                password = "hunter2",
                nested = ?nested,
                alpha = "first",
                "ordered"
            );
        });

        let out = buf.contents();
        assert_eq!(out.lines().count(), 1, "one JSON event: {out:?}");
        let line = out.lines().next().expect("one JSON line");
        assert_top_level_key_order(
            line,
            &[
                "alpha",
                "level",
                "message",
                "nested",
                "password",
                "span_id",
                "target",
                "timestamp",
                "zeta",
            ],
        );

        let doc: Value = serde_json::from_str(line).expect("parse ordered event");
        assert_eq!(doc["password"], crate::redact::REDACTED);
        let nested = doc["nested"].as_str().expect("nested Debug string");
        assert!(nested.contains("ldv_at_[redacted]"), "nested: {nested}");
        assert!(nested.contains("visible"), "nested: {nested}");
        assert!(!out.contains("hunter2"), "sensitive field leaked: {out}");
        assert!(!out.contains("deadbeef"), "nested token leaked: {out}");
    }

    #[test]
    fn secrets_in_debug_and_message_paths_are_scrubbed() {
        #[derive(Debug)]
        struct Failure {
            url: String,
        }

        let buf = BufferWriter::new();
        let subscriber = test_subscriber(&buf);
        tracing::subscriber::with_default(subscriber, || {
            tracing::warn!(
                error = Failure {
                    url: "postgres://admin:pw@db/libredev".into()
                }
                .url
                .as_str(),
                "migration failed"
            );
            tracing::error!(cause = ?Failure { url: "Bearer s3cr3t-material".into() }, "provider died");
            tracing::error!("raw token ldv_at_0123456789ab_deadbeef rejected by upstream");
        });
        let out = buf.contents();
        assert!(
            !out.contains("pw@db") && !out.contains("s3cr3t"),
            "leak: {out}"
        );
        assert!(!out.contains("deadbeef"), "token leak: {out}");
        assert!(out.contains("ldv_at_[redacted]"));
        assert!(out.contains("[redacted]@db"));
    }

    #[test]
    fn span_id_is_emitted_inside_a_span() {
        let buf = BufferWriter::new();
        let subscriber = test_subscriber(&buf);
        tracing::subscriber::with_default(subscriber, || {
            tracing::info!("outside");
            let span = tracing::info_span!("http.request");
            let _guard = span.enter();
            tracing::info!("inside");
        });
        let out = buf.contents();
        let mut lines = out.lines().map(|line| {
            let doc: serde_json::Value = serde_json::from_str(line).unwrap();
            (
                doc["message"].as_str().unwrap().to_owned(),
                doc.get("span_id").cloned(),
            )
        });
        let (msg, span) = lines.next().unwrap();
        assert_eq!(msg, "outside");
        assert!(span.is_none(), "no span_id outside a span");
        let (msg, span) = lines.next().unwrap();
        assert_eq!(msg, "inside");
        let id = span.expect("span_id inside a span");
        assert_eq!(id.as_str().unwrap().len(), 16, "hex id: {id}");
    }

    #[test]
    fn human_lines_are_redacted_too() {
        let buf = BufferWriter::new();
        let subscriber = registry::Registry::default()
            .with(EnvFilter::new("trace"))
            .with(
                fmt::layer()
                    .event_format(RedactingFormat::human())
                    .with_writer(buf.clone()),
            );
        tracing::subscriber::with_default(subscriber, || {
            tracing::info!(
                client_secret = "topsecret",
                route = "/api/v1/buildinfo",
                "served"
            );
        });
        let out = buf.contents();
        assert!(!out.contains("topsecret"), "leak: {out}");
        assert!(out.contains("client_secret=[redacted]"));
        assert!(out.contains("served"));
        assert!(out.contains("route=/api/v1/buildinfo"));
    }

    /// The subscriber must not hold the old `fields`-nesting shape; the
    /// contract keeps every event field at the top level.
    #[test]
    fn fields_are_top_level_not_nested() {
        let buf = BufferWriter::new();
        let subscriber = test_subscriber(&buf);
        tracing::subscriber::with_default(subscriber, || {
            tracing::info!(answer = 42, "life");
        });
        let doc: serde_json::Value =
            serde_json::from_str(buf.contents().lines().next().unwrap()).unwrap();
        assert_eq!(doc["answer"], 42);
        assert!(doc.get("fields").is_none());
    }

    #[test]
    fn human_file_output_is_flushed_and_redacted() {
        let dir = TestDir::new();
        let path = dir.path.join("human.log");
        let writer = FileWriter::new(&path).expect("open human log");
        {
            let subscriber = file_subscriber(&writer, RedactingFormat::human());
            tracing::subscriber::with_default(subscriber, || {
                tracing::info!(
                    client_secret = "topsecret",
                    route = "/api/v1/buildinfo",
                    "served"
                );
            });
        }

        // The event is visible before shutdown: there is no userspace backlog.
        let out = std::fs::read_to_string(&path).expect("read flushed human log");
        assert_eq!(out.lines().count(), 1, "one human line: {out:?}");
        assert!(out.contains("served"));
        assert!(out.contains("route=/api/v1/buildinfo"));
        assert!(out.contains("client_secret=[redacted]"));
        assert!(!out.contains("topsecret"), "secret leaked: {out}");
        writer.shutdown().expect("shutdown human log");
    }

    #[test]
    fn json_file_output_preserves_contract_and_redacts_private_material() {
        let dir = TestDir::new();
        let path = dir.path.join("json.log");
        let writer = FileWriter::new(&path).expect("open JSON log");
        let private_key =
            "-----BEGIN PRIVATE KEY-----\nPRIVATE-MATERIAL\n-----END PRIVATE KEY-----";
        let token = "ldv_at_0123456789ab_deadbeef";
        let url = "postgres://admin:pw@db/libredev";
        let query_url = "https://example.test/path?access_token=query-secret&next=1";
        {
            let subscriber = file_subscriber(&writer, RedactingFormat::json());
            tracing::subscriber::with_default(subscriber, || {
                tracing::error!(
                    private_key = private_key,
                    pem_message = private_key,
                    authorization = "Bearer topsecret-token",
                    request_id = "01JABC",
                    query_url = query_url,
                    "rejected {} at {}",
                    token,
                    url
                );
            });
        }

        let out = std::fs::read_to_string(&path).expect("read JSON log");
        let doc: serde_json::Value =
            serde_json::from_str(out.lines().next().expect("one JSON event")).unwrap();
        assert_eq!(doc["request_id"], "01JABC");
        assert_eq!(doc["private_key"], crate::redact::REDACTED);
        assert_eq!(doc["pem_message"], crate::redact::REDACTED);
        assert_eq!(doc["authorization"], crate::redact::REDACTED);
        assert!(doc["message"].as_str().unwrap().contains("ldv_at_[redacted]"));
        assert!(doc["message"].as_str().unwrap().contains("[redacted]@db"));
        let rendered_query_url = doc["query_url"].as_str().unwrap();
        assert!(rendered_query_url.contains("access_token=[redacted]"));
        assert!(rendered_query_url.contains("next=1"));
        for forbidden in [
            "PRIVATE-MATERIAL",
            "BEGIN PRIVATE KEY",
            "topsecret-token",
            "deadbeef",
            "pw@db",
            "query-secret",
        ] {
            assert!(!out.contains(forbidden), "private material leaked: {out}");
        }
        writer.shutdown().expect("shutdown JSON log");
    }

    #[cfg(unix)]
    #[test]
    fn file_permissions_are_restrictive_even_for_an_existing_file() {
        use std::os::unix::fs::PermissionsExt;

        let dir = TestDir::new();
        let path = dir.path.join("permissions.log");
        std::fs::write(&path, b"existing\n").expect("create existing log");
        let mut permissions = std::fs::metadata(&path)
            .expect("metadata existing log")
            .permissions();
        permissions.set_mode(0o644);
        std::fs::set_permissions(&path, permissions).expect("make fixture permissive");

        let writer = FileWriter::new(&path).expect("open existing log");
        let mode = std::fs::metadata(&path)
            .expect("metadata opened log")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "log permissions must be owner-only");
        writer.shutdown().expect("shutdown permissions log");

        let new_path = dir.path.join("new.log");
        let new_writer = FileWriter::new(&new_path).expect("open new log");
        let new_mode = std::fs::metadata(&new_path)
            .expect("metadata new log")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(new_mode, 0o600, "new logs must be owner-only");
        new_writer.shutdown().expect("shutdown new log");
    }

    #[cfg(unix)]
    #[test]
    fn unreadable_existing_file_fails_early_when_permissions_apply() {
        use std::os::unix::fs::PermissionsExt;

        let dir = TestDir::new();
        let path = dir.path.join("unreadable.log");
        std::fs::write(&path, b"private\n").expect("create unreadable fixture");
        let mut permissions = std::fs::metadata(&path)
            .expect("metadata unreadable fixture")
            .permissions();
        permissions.set_mode(0o200);
        std::fs::set_permissions(&path, permissions).expect("make fixture write-only");

        // Root and some privileged test runners can bypass mode bits. In that
        // case the path really is readable to this process, so there is no
        // unreadable-path condition to assert.
        if std::fs::File::open(&path).is_ok() {
            let mut permissions = std::fs::metadata(&path)
                .expect("metadata privileged fixture")
                .permissions();
            permissions.set_mode(0o600);
            std::fs::set_permissions(&path, permissions)
                .expect("restore privileged fixture permissions");
            return;
        }

        let error = FileWriter::new(&path).expect_err("write-only file must fail");
        let rendered = error.to_string();
        assert!(!rendered.contains("unreadable.log"), "path leaked");
        let mut permissions = std::fs::metadata(&path)
            .expect("metadata unreadable fixture after refusal")
            .permissions();
        permissions.set_mode(0o600);
        std::fs::set_permissions(&path, permissions)
            .expect("restore unreadable fixture permissions");
    }

    #[test]
    fn writes_flush_on_events_and_shutdown_is_explicit() {
        let dir = TestDir::new();
        let path = dir.path.join("flush.log");
        let writer = FileWriter::new(&path).expect("open flush log");
        {
            let mut handle = writer.make_writer();
            std::io::Write::write_all(&mut handle, b"first\n").expect("write first event");
        }
        assert_eq!(
            std::fs::read_to_string(&path).expect("read flushed event"),
            "first\n"
        );
        writer.shutdown().expect("shutdown flush log");
        let mut closed = writer.make_writer();
        assert!(
            std::io::Write::write_all(&mut closed, b"second\n").is_err(),
            "shutdown must not accept later writes"
        );
    }

    #[test]
    fn rotation_is_bounded_and_preserves_complete_events() {
        let dir = TestDir::new();
        let path = dir.path.join("rotation.log");
        let writer = FileWriter::with_rotation(&path, 24, 2).expect("open rotation log");
        for index in 0..6 {
            let line = format!("event-{index:02}-abcdefgh\n");
            let mut handle = writer.make_writer();
            std::io::Write::write_all(&mut handle, line.as_bytes()).expect("write rotated event");
        }
        writer.shutdown().expect("shutdown rotation log");

        let active = std::fs::read_to_string(&path).expect("read active rotation");
        let first = std::fs::read_to_string(dir.path.join("rotation.log.1"))
            .expect("read first backup");
        let second = std::fs::read_to_string(dir.path.join("rotation.log.2"))
            .expect("read second backup");
        assert!(active.contains("event-05"), "active: {active}");
        assert!(first.contains("event-04"), "first backup: {first}");
        assert!(second.contains("event-03"), "second backup: {second}");
        assert!(!dir.path.join("rotation.log.3").exists());
        let files = std::fs::read_dir(&dir.path)
            .expect("list rotation directory")
            .count();
        assert_eq!(files, 3, "active plus exactly two backups");
    }

    #[test]
    fn invalid_paths_fail_early_without_disclosing_the_path() {
        let dir = TestDir::new();
        let secret = "credential-bearing-private-path";
        let path = dir.path.join(secret).join("missing").join("server.log");
        let error = FileWriter::new(&path).expect_err("missing parent must fail");
        let rendered = error.to_string();
        assert!(rendered.contains("open"), "error: {rendered}");
        assert!(!rendered.contains(secret), "path leaked: {rendered}");
        assert!(!rendered.contains("server.log"), "filename leaked: {rendered}");
        assert!(!path.exists(), "invalid path must not be created");
    }

    #[test]
    fn unwritable_parent_fails_early_without_touching_existing_content() {
        let dir = TestDir::new();
        let parent = dir.path.join("not-a-directory");
        std::fs::write(&parent, b"do-not-disclose").expect("create parent fixture");
        let error = FileWriter::new(parent.join("server.log"))
            .expect_err("a file cannot be a log parent directory");
        let rendered = error.to_string();
        assert!(!rendered.contains("server.log"), "path leaked: {rendered}");
        assert!(!rendered.contains("do-not-disclose"), "content leaked");
        assert_eq!(
            std::fs::read(&parent).expect("read untouched parent fixture"),
            &b"do-not-disclose"[..]
        );
    }

    #[test]
    fn concurrent_file_events_are_complete_json_lines() {
        let dir = TestDir::new();
        let path = dir.path.join("concurrent.log");
        let writer = FileWriter::new(&path).expect("open concurrent log");
        let mut workers = Vec::new();
        for worker_id in 0..4u64 {
            let writer = writer.clone();
            workers.push(std::thread::spawn(move || {
                let subscriber = file_subscriber(&writer, RedactingFormat::json());
                tracing::subscriber::with_default(subscriber, || {
                    for sequence in 0..25u64 {
                        tracing::info!(
                            worker = worker_id,
                            sequence = sequence,
                            "concurrent event"
                        );
                    }
                });
            }));
        }
        for worker in workers {
            worker.join().expect("logging worker panicked");
        }
        writer.shutdown().expect("shutdown concurrent log");

        let out = std::fs::read_to_string(&path).expect("read concurrent log");
        let mut seen = std::collections::BTreeSet::new();
        for line in out.lines() {
            let doc: serde_json::Value = serde_json::from_str(line)
                .unwrap_or_else(|error| panic!("interleaved JSON line {line:?}: {error}"));
            assert_eq!(doc["message"], "concurrent event");
            let pair = (
                doc["worker"].as_u64().expect("numeric worker"),
                doc["sequence"].as_u64().expect("numeric sequence"),
            );
            assert!(seen.insert(pair), "duplicate event: {pair:?}");
        }
        assert_eq!(seen.len(), 100, "all concurrent events arrived intact");
    }
}
