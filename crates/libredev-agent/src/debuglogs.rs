//! Agent-runtime debug logs: a rotating file appender plus the bounded
//! local read API behind `GET /api/v0/debug/logs` (spec 07 local surface,
//! spec 13 unix-socket authority).
//!
//! Two halves live here, deliberately independent:
//!
//! 1. **Write side** — [`RuntimeLogWriter`] is an independently designed
//!    rotating file appender used as a `tracing` `MakeWriter`. It sits
//!    *alongside* the existing process-stream subscriber (stderr), never
//!    replaces it: the supervisor keeps emitting to the process stream and
//!    the same events additionally land in `<log_dir>/runtime/agent.log`.
//!    Rotation is size-triggered with an explicit active-file ceiling and an
//!    explicit rotated-file retention bound; the root directory is created
//!    `0700` and every log file is `0600` (the runtime log may echo
//!    diagnostics a workspace user must not read).
//!
//! 2. **Read side** — [`read_debug_logs`] serves the local debug-log route:
//!    it enumerates the active file plus rotated files newest-first, applies
//!    an active-read ceiling and a combined-response ceiling, emits explicit
//!    machine-tagged truncation markers when anything was omitted, and
//!    confines all filesystem access to the configured log root. No request
//!    input ever becomes a path component: matching files are admitted only
//!    by exact name grammar, symlinks and non-regular files are refused,
//!    and the scan is bounded in entries and file count.
//!
//! The wire contract, ceilings, marker vocabulary, cursor semantics and the
//! server/CLI integration handoff are pinned in
//! `reports/agent-runtime-debug-logs.md`. Directory-FD confinement, target
//! support, and enumeration-bound behavior are detailed in
//! `reports/debuglog-confinement-enumeration.md`.
//!
//! This module is an independent implementation. Coder's agent debug-log
//! behavior (same route shape, 10 MiB active / 100 MiB combined ceilings)
//! was used only as a behavioral reference; no Coder source is copied and
//! `LICENSE.enterprise` is not implicated.

use std::ffi::OsString;
use std::fs::File;
use std::io::{self, Read, Seek, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use self::platform::LogRoot;
use chrono::{DateTime, Utc};

/// Sub-directory of the configured `log_dir` that roots the runtime debug
/// log. Kept separate from the per-script log files the script runner
/// already writes under `log_dir`, so the reader never scans script output.
pub const RUNTIME_SUBDIR: &str = "runtime";
/// Name of the active (currently appended) runtime log file.
pub const ACTIVE_LOG_NAME: &str = "agent.log";
/// Prefix of rotated files: `agent.log.1` (newest rotated), `agent.log.2`,
/// ... Higher index means older content.
pub const ROTATED_LOG_PREFIX: &str = "agent.log.";

/// Default active-file size at which rotation triggers (8 MiB soft ceiling).
pub const DEFAULT_ACTIVE_MAX_BYTES: u64 = 8 << 20;
/// Default number of rotated files retained next to the active file.
pub const DEFAULT_MAX_ROTATED_FILES: usize = 5;
/// Active-file read ceiling enforced by [`read_debug_logs`] (contract).
pub const DEBUG_LOGS_ACTIVE_MAX_BYTES: u64 = 10 * 1024 * 1024;
/// Combined-response read ceiling enforced by [`read_debug_logs`] (contract).
pub const DEBUG_LOGS_COMBINED_MAX_BYTES: u64 = 100 * 1024 * 1024;
/// Hard bound on how many matching files one read considers at all.
pub const DEBUG_LOGS_MAX_FILES: usize = 64;
/// Hard bound on directory entries one read will inspect.
pub const DEBUG_LOGS_MAX_DIR_ENTRIES: usize = 1024;
/// Maximum accepted digits in a rotated-file index (defence against a
/// hostile `agent.log.99999999` name).
const MAX_ROTATED_INDEX_DIGITS: usize = 4;

/// Prefix of every truncation marker line this module emits. The marker
/// text is advisory inside the body (log bytes can contain anything, and a
/// workspace user who can write the log directory can forge the prefix);
/// the authoritative truncation signal is the `X-LibreDev-Logs-Truncated`
/// response header, which the local API computes from
/// [`DebugLogRead::truncated`] and no log byte can influence.
pub const MARKER_PREFIX: &str = "# libredev-debuglogs ";

/// Rotation/retention bounds for [`RuntimeLogWriter`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RotationConfig {
    /// Active-file size that triggers a rotation on the next flush.
    pub active_max_bytes: u64,
    /// Number of rotated files kept (`agent.log.1..=agent.log.N`). Files
    /// older than the oldest retained rotated file are deleted on rotation.
    pub max_rotated_files: usize,
}

impl Default for RotationConfig {
    fn default() -> Self {
        Self {
            active_max_bytes: DEFAULT_ACTIVE_MAX_BYTES,
            max_rotated_files: DEFAULT_MAX_ROTATED_FILES,
        }
    }
}

/// Compose the debug-log root directory path for a configured `log_dir`.
/// Both the appender (binary startup) and the local API (per epoch) resolve
/// the root through this single helper so the two halves cannot drift.
#[must_use]
pub fn debug_log_root(log_dir: &Path) -> PathBuf {
    log_dir.join(RUNTIME_SUBDIR)
}

// ---------------------------------------------------------------------------
// Write side: rotating appender
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct WriterState {
    /// Pinned directory handle. Every namespace operation is relative to
    /// this handle, never to a path that can be swapped between operations.
    root: LogRoot,
    file: File,
    /// Identity verified when `file` was opened and re-checked before each
    /// append/rename so a replaced active name is never followed or moved.
    active_identity: FileIdentity,
}

/// Cloneable, thread-safe rotating log writer used as a `tracing`
/// `MakeWriter`. Each formatted event borrows a [`RuntimeLogEvent`] sink;
/// the whole event lands in one locked write, and rotation happens inside
/// the same lock, so concurrent emitters never interleave records or race
/// the rename sequence.
#[derive(Clone, Debug)]
pub struct RuntimeLogWriter {
    root: PathBuf,
    config: RotationConfig,
    state: Arc<Mutex<WriterState>>,
    /// Latch for the once-per-writer degradation warning. Diagnostics about
    /// the debug log must never recurse: emitting through `tracing` while
    /// holding the writer lock would re-enter this layer (deadlock), and a
    /// failing append that warns from `Drop` would re-trigger itself.
    degraded_warned: Arc<std::sync::atomic::AtomicBool>,
}

impl RuntimeLogWriter {
    /// Create (or reopen) the rotating runtime log under `root`.
    ///
    /// The root is created with `0700` permissions and the active file with
    /// `0600` (permissions are set explicitly, never inherited from the
    /// process umask, matching the credential writer's owner-only stance).
    /// An existing active file is appended to; its current size is the
    /// rotation baseline.
    ///
    /// # Errors
    ///
    /// Returns the underlying `std::io::Error` when the directory or file
    /// cannot be created/opened, or when an existing active file is not a
    /// regular file (e.g. a planted symlink) — the writer refuses to append
    /// through symlinks rather than redirecting runtime logs elsewhere.
    pub fn create(root: &Path, config: RotationConfig) -> io::Result<Self> {
        // Open and permission the directory through its own handle. The
        // final component is never a followed symlink; all later operations
        // use this pinned directory rather than re-resolving `root`.
        let directory = LogRoot::open(root, true)?;
        let expected = match platform::inspect_at(&directory, ACTIVE_LOG_NAME)? {
            Some(entry) => Some(regular_identity(&entry, ACTIVE_LOG_NAME)?),
            None => None,
        };
        // `open_append_at` combines no-follow open, opened-file type check,
        // and (for an existing file) device/inode comparison. A swap between
        // this inspection and open therefore fails closed rather than being
        // followed or silently accepted.
        let file = platform::open_append_at(&directory, ACTIVE_LOG_NAME, expected)?;
        let active_identity = platform::identity_of(&file)?;
        Ok(Self {
            root: root.to_path_buf(),
            config,
            state: Arc::new(Mutex::new(WriterState {
                root: directory,
                file,
                active_identity,
            })),
            degraded_warned: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        })
    }

    /// Root directory this writer appends under.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Current on-disk size of the active file (diagnostic/test hook).
    ///
    /// # Errors
    ///
    /// Propagates the `std::io::Error` from the metadata read.
    pub fn active_size(&self) -> io::Result<u64> {
        let state = self.state.lock().expect("debug log writer lock poisoned");
        verify_active_locked(&state)?;
        state.file.metadata().map(std::fs::Metadata::len)
    }

    /// Flush one complete formatted event: rotate first if the active file
    /// has reached the ceiling, then append. A failed rotation degrades to
    /// the current handle only while that handle still passes the active-name
    /// identity check. If the name was moved or replaced, the append fails
    /// closed rather than risking a write outside the pinned root.
    ///
    /// Never emits `tracing` itself. It returns `Ok(Some(reason))` when the
    /// append succeeded but rotation was degraded, and the caller logs
    /// after the lock is released — logging while holding the writer lock
    /// would re-enter this very layer and deadlock the non-reentrant mutex.
    fn write_event(&self, bytes: &[u8]) -> Result<Option<String>, io::Error> {
        let mut degraded = None;
        {
            let mut state = self.state.lock().expect("debug log writer lock poisoned");
            // Never append to an orphaned handle after the active name was
            // replaced. The handle and the no-follow directory lookup must
            // still name the same regular file.
            verify_active_locked(&state)?;
            // The opened file is the size authority for the inode that was
            // confined above; metadata failures are explicit, never zero.
            let size = state.file.metadata()?.len();
            if size >= self.config.active_max_bytes {
                if let Err(error) = rotate_locked(&mut state, self.config) {
                    degraded = Some(error.to_string());
                    // Preserve bounded degradation only when the old active
                    // inode is still the confined active file. If rotation
                    // moved it aside or an attacker replaced the name, an
                    // append could escape the root and is refused instead.
                    if let Err(active_error) = verify_active_locked(&state) {
                        return Err(io::Error::new(
                            active_error.kind(),
                            format!(
                                "rotation failed ({error}) and the active file failed its confinement check ({active_error})"
                            ),
                        ));
                    }
                }
            }
            #[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
            run_test_hook(
                TestHookPoint::BeforeAppend,
                state.root.path(),
                ACTIVE_LOG_NAME,
            );
            // This is deliberately after the test seam as well as the
            // rotation seam: a deterministic swap at append must be seen by
            // the final identity check before any bytes are written.
            verify_active_locked(&state)?;
            (&mut state.file).write_all(bytes)?;
            (&mut state.file).flush()?;
        }
        Ok(degraded)
    }

    /// Log a debug-surface degradation on the process stream, at most once
    /// per writer, and only from a context that holds no writer lock. The
    /// message never echoes log content or credentials.
    fn warn_degraded_once(&self, context: &str, reason: &str) {
        use std::sync::atomic::Ordering;
        if self.degraded_warned.swap(true, Ordering::Relaxed) {
            return;
        }
        tracing::warn!(
            reason = %reason,
            "runtime debug log {context}; the process stream is unaffected"
        );
    }
}

/// Verify both sides of the active-file confinement invariant: the open
/// handle still has its originally verified identity, and a fresh no-follow
/// lookup relative to the pinned root names that same regular file.
fn verify_active_locked(state: &WriterState) -> io::Result<()> {
    if platform::identity_of(&state.file)? != state.active_identity {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "runtime debug log open handle changed identity",
        ));
    }
    let inspected = platform::inspect_at(&state.root, ACTIVE_LOG_NAME)?.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            "runtime debug log active path disappeared",
        )
    })?;
    let identity = regular_identity(&inspected, ACTIVE_LOG_NAME)?;
    if identity != state.active_identity {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "runtime debug log active path was replaced",
        ));
    }
    Ok(())
}

/// Shift `agent.log.N-1 -> agent.log.N` down to `agent.log.1`, move the
/// active file to `agent.log.1`, and open a fresh active file. Every lookup,
/// deletion, and rename is relative to the writer's pinned directory handle.
/// The caller holds the writer lock.
fn rotate_locked(state: &mut WriterState, config: RotationConfig) -> io::Result<()> {
    let rotated_name = |index: usize| format!("{ROTATED_LOG_PREFIX}{index}");
    // Delete the oldest generation first (bounded retention). A symlink or
    // other non-regular entry is refused, never followed or removed.
    let oldest = rotated_name(config.max_rotated_files);
    if let Some(entry) = platform::inspect_at(&state.root, &oldest)? {
        let identity = regular_identity(&entry, &oldest)?;
        platform::remove_regular_at(&state.root, &oldest, identity)?;
    }
    // Shift upward from the oldest end so no rename target collides. Source
    // identity and destination absence are checked without following links.
    for index in (1..config.max_rotated_files).rev() {
        let from = rotated_name(index);
        let Some(entry) = platform::inspect_at(&state.root, &from)? else {
            continue;
        };
        let identity = regular_identity(&entry, &from)?;
        platform::rename_regular_at(&state.root, &from, &rotated_name(index + 1), identity)?;
    }
    // Move only the exact active inode aside, then create a new active file
    // with O_EXCL so a plant at the fresh name cannot be opened or appended.
    platform::rename_regular_at(
        &state.root,
        ACTIVE_LOG_NAME,
        &rotated_name(1),
        state.active_identity,
    )?;
    let file = platform::open_append_at(&state.root, ACTIVE_LOG_NAME, None)?;
    let active_identity = platform::identity_of(&file)?;
    state.file = file;
    state.active_identity = active_identity;
    Ok(())
}

/// Per-event sink returned by the `MakeWriter` impl: buffers the event and
/// writes it (with rotation) on drop, so a `write_fmt` that fails mid-event
/// still flushes what completed rather than losing partial records.
#[derive(Debug)]
pub struct RuntimeLogEvent {
    writer: RuntimeLogWriter,
    buffer: Vec<u8>,
}

impl Write for RuntimeLogEvent {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.buffer.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn write_all(&mut self, buf: &[u8]) -> io::Result<()> {
        self.buffer.extend_from_slice(buf);
        Ok(())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Drop for RuntimeLogEvent {
    fn drop(&mut self) {
        let bytes = std::mem::take(&mut self.buffer);
        if bytes.is_empty() {
            return;
        }
        match self.writer.write_event(&bytes) {
            Ok(Some(reason)) => self
                .writer
                .warn_degraded_once("rotation was degraded", &reason),
            Ok(None) => {}
            Err(error) => {
                // Last-resort channel: the file path failed, so report on
                // the process stream. The once-latch guarantees this warn's
                // own dispatch (which may re-enter this layer and fail
                // again) cannot spiral.
                self.writer
                    .warn_degraded_once("append failed", &error.to_string());
            }
        }
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for RuntimeLogWriter {
    type Writer = RuntimeLogEvent;

    fn make_writer(&'a self) -> Self::Writer {
        RuntimeLogEvent {
            writer: self.clone(),
            buffer: Vec::new(),
        }
    }
}

/// `FormatTime` that stamps every record with a UTC RFC 3339 timestamp
/// (millisecond precision) as the *first* token of the line. The read-side
/// cursor depends on this invariant: for writer-produced records the bytes
/// up to the first whitespace are always an RFC 3339 timestamp.
#[derive(Clone, Copy, Debug, Default)]
pub struct Rfc3339UtcTime;

impl tracing_subscriber::fmt::time::FormatTime for Rfc3339UtcTime {
    fn format_time(&self, w: &mut tracing_subscriber::fmt::format::Writer<'_>) -> std::fmt::Result {
        let stamp = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        std::fmt::Write::write_str(w, &stamp)
    }
}

/// Build the rotating-file `tracing` layer for `writer`. The layer uses the
/// standard fmt formatting with ANSI disabled (the file is machine
/// consumed) and [`Rfc3339UtcTime`] timestamps; it is composed alongside —
/// never instead of — the process-stream layer.
pub fn runtime_log_layer<S>(writer: RuntimeLogWriter) -> tracing_subscriber::fmt::Layer<S>
where
    S: for<'a> tracing_subscriber::registry::LookupSpan<'a> + tracing::Subscriber,
{
    tracing_subscriber::fmt::layer()
        .with_ansi(false)
        .with_timer(Rfc3339UtcTime)
        .with_writer(writer)
}

// ---------------------------------------------------------------------------
// Read side: bounded debug-log read for the local API
// ---------------------------------------------------------------------------

/// Read-side bounds for [`read_debug_logs`]. The defaults are the pinned
/// wire contract; tests inject smaller bounds to exercise the ceilings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReadLimits {
    /// Maximum bytes read from any single file (its newest tail survives).
    pub active_max_bytes: u64,
    /// Maximum log bytes emitted in one combined response.
    pub combined_max_bytes: u64,
    /// Maximum number of matching files considered at all.
    pub max_files: usize,
    /// Maximum directory entries inspected during enumeration.
    pub max_dir_entries: usize,
}

impl Default for ReadLimits {
    fn default() -> Self {
        Self {
            active_max_bytes: DEBUG_LOGS_ACTIVE_MAX_BYTES,
            combined_max_bytes: DEBUG_LOGS_COMBINED_MAX_BYTES,
            max_files: DEBUG_LOGS_MAX_FILES,
            max_dir_entries: DEBUG_LOGS_MAX_DIR_ENTRIES,
        }
    }
}

/// Why a read failed. The local API maps these to explicit non-success
/// responses; an empty `200` is never produced for any of them.
#[derive(Debug, thiserror::Error)]
pub enum DebugLogReadError {
    /// The configured log root is missing, unreadable, or holds no active
    /// `agent.log`. Older agents that never created it land here — an
    /// explicit error, not empty logs.
    #[error("debug log root {}: {source}", root.display())]
    Root {
        root: PathBuf,
        #[source]
        source: io::Error,
    },
    /// The active file could not be opened. Without the active file there
    /// is no anchor for "current" logs, so the request fails explicitly.
    #[error("could not open active debug log {name}: {source}")]
    Active {
        name: String,
        #[source]
        source: io::Error,
    },
    /// A rotated file failed to read (after the vanished-file race was
    /// handled). Never downgraded to an empty success.
    #[error("could not read debug log file {name}: {source}")]
    File {
        name: String,
        #[source]
        source: io::Error,
    },
}

/// Outcome of one bounded read. `truncated` feeds the authoritative
/// `X-LibreDev-Logs-Truncated` header; `body` carries the same omissions as
/// advisory marker lines.
#[derive(Clone, Debug)]
pub struct DebugLogRead {
    /// Chronologically ordered log bytes (oldest first), with marker lines
    /// inserted where content was omitted.
    pub body: Vec<u8>,
    /// True when any available content was omitted by a ceiling, budget,
    /// retention, scan bound, refused entry, cursor-unplaceable line, or a
    /// vanished/replaced-file race.
    pub truncated: bool,
}

/// Device/inode identity pinned at enumeration or writer open and compared
/// with the opened handle. This catches regular-file swaps as well as links.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct FileIdentity {
    device: u64,
    inode: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum EntryKind {
    Regular,
    Symlink,
    Other,
}

#[derive(Clone, Copy, Debug)]
struct InspectedEntry {
    kind: EntryKind,
    identity: FileIdentity,
}

/// One matching log file found during enumeration.
#[derive(Clone, Debug)]
struct Candidate {
    name: String,
    /// `None` for the active file; rotated index otherwise.
    rotated_index: Option<usize>,
    /// No-follow identity observed relative to the pinned root directory.
    identity: FileIdentity,
}

impl Candidate {
    /// Newest-first read/pick order: active (0), then `.1`, `.2`, ...
    fn sort_key(&self) -> usize {
        self.rotated_index.unwrap_or(0)
    }
}

/// Parse the `agent.log` / `agent.log.N` exact name grammar. Anything else
/// (including traversal-looking names) simply does not match: no request
/// input ever becomes a path component, which is the structural root-escape
/// defence. `Some(None)` is the active file, `Some(Some(index))` rotated.
fn classify_name(name: &str) -> Option<Option<usize>> {
    if name == ACTIVE_LOG_NAME {
        return Some(None);
    }
    let digits = name.strip_prefix(ROTATED_LOG_PREFIX)?;
    if digits.is_empty()
        || digits.len() > MAX_ROTATED_INDEX_DIGITS
        || !digits.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let index = digits.parse::<usize>().ok()?;
    // `agent.log.0` is not part of the writer grammar; refuse it as data.
    if index == 0 {
        return None;
    }
    Some(Some(index))
}

fn regular_identity(entry: &InspectedEntry, name: &str) -> io::Result<FileIdentity> {
    match entry.kind {
        EntryKind::Regular => Ok(entry.identity),
        EntryKind::Symlink => Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("debug log path {name} is a symlink"),
        )),
        EntryKind::Other => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("debug log path {name} is not a regular file"),
        )),
    }
}

/// Enumeration metadata must travel with the candidates: a bound hit is an
/// omission even when no candidate happened to be present beyond the bound.
#[derive(Debug)]
struct Enumeration {
    candidates: Vec<Candidate>,
    refused_entries: usize,
    directory_bound_hit: bool,
    inspected_entries: usize,
}

/// Deterministic, thread-local fault injection for the unit tests. Integration
/// tests use only the public API; these seams exist solely in secure-backend
/// unit-test builds.
#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TestHookPoint {
    BeforeReadOpen,
    AfterReadOpen,
    BeforeAppendOpen,
    BeforeAppend,
    BeforeRotationRemove,
    BeforeRotationRename,
}

#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
type TestHook = Box<dyn FnMut(TestHookPoint, &Path, &str)>;

#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
thread_local! {
    static TEST_HOOK: std::cell::RefCell<Option<TestHook>> = const { std::cell::RefCell::new(None) };
}

#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
fn set_test_hook(hook: impl FnMut(TestHookPoint, &Path, &str) + 'static) {
    TEST_HOOK.with(|slot| *slot.borrow_mut() = Some(Box::new(hook)));
}

#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
fn run_test_hook(point: TestHookPoint, root: &Path, name: &str) {
    // Taking the hook makes every injection one-shot and avoids running user
    // fixture code while the thread-local `RefCell` is borrowed.
    let hook = TEST_HOOK.with(|slot| slot.borrow_mut().take());
    if let Some(mut hook) = hook {
        hook(point, root, name);
    }
}

// std has no directory-FD-relative open/rename interface. Linux and macOS use
// the agent's existing libc dependency for openat/fstatat/renameat/unlinkat and
// a fresh relative directory FD for enumeration. Other targets fail closed with
// `Unsupported`; they never fall back to a pathname open that follows links.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[allow(
    unsafe_code,
    reason = "POSIX directory-FD-relative no-follow operations are not exposed by std"
)]
mod platform {
    use std::ffi::{CStr, CString, OsStr, OsString};
    use std::fs::File;
    use std::io;
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use std::path::Path;
    #[cfg(test)]
    use std::path::PathBuf;

    use super::{EntryKind, FileIdentity, InspectedEntry, regular_identity};
    #[cfg(test)]
    use super::TestHookPoint;

    #[cfg(target_os = "linux")]
    unsafe extern "C" {
        fn __errno_location() -> *mut libc::c_int;
    }

    #[cfg(target_os = "macos")]
    unsafe extern "C" {
        fn __error() -> *mut libc::c_int;
    }

    #[derive(Debug)]
    pub struct LogRoot {
        file: File,
        #[cfg(test)]
        path: PathBuf,
    }

    impl LogRoot {
        pub fn open(path: &Path, create: bool) -> io::Result<Self> {
            let file = if let Some(name) = path.file_name() {
                let parent = path.parent().unwrap_or(Path::new("."));
                if create && !parent.as_os_str().is_empty() {
                    // Only the configured parent is initialized by pathname.
                    // The final root component is created/opened relative to
                    // the resulting parent FD, never through create_dir_all.
                    std::fs::create_dir_all(parent)?;
                }
                let parent = if parent.as_os_str().is_empty() {
                    Path::new(".")
                } else {
                    parent
                };
                let parent_c = cstring(parent.as_os_str().as_bytes())?;
                // Parent components are the configured trust boundary and are
                // resolved once. The final root name is handled no-follow below.
                // SAFETY: `parent_c` is live and NUL-terminated; success returns
                // a new FD owned exactly once by `parent_file`.
                let parent_fd = unsafe {
                    libc::open(
                        parent_c.as_ptr(),
                        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
                    )
                };
                if parent_fd < 0 {
                    return Err(io::Error::last_os_error());
                }
                // SAFETY: `parent_fd` is the fresh open result and has no owner.
                let parent_file = unsafe { File::from_raw_fd(parent_fd) };
                let name_c = cstring(name.as_bytes())?;
                if create {
                    // mkdirat does not follow a final symlink. EEXIST is then
                    // resolved by the no-follow open, so even a dangling root
                    // symlink cannot cause creation at its outside target.
                    // SAFETY: valid parent FD and live NUL-terminated final name.
                    let result = unsafe {
                        libc::mkdirat(parent_file.as_raw_fd(), name_c.as_ptr(), 0o700)
                    };
                    if result != 0 {
                        let error = io::Error::last_os_error();
                        if error.kind() != io::ErrorKind::AlreadyExists {
                            return Err(error);
                        }
                    }
                }
                open_directory_at(parent_file.as_raw_fd(), &name_c)?
            } else {
                // Paths such as `/` and `.` have no final file name to create.
                // Open the configured path itself no-follow; parent resolution
                // remains the same explicitly trusted boundary as above.
                let path_c = cstring(path.as_os_str().as_bytes())?;
                // SAFETY: `path_c` is live and NUL-terminated; success returns
                // a new FD owned exactly once by the returned File.
                let fd = unsafe {
                    libc::open(
                        path_c.as_ptr(),
                        libc::O_RDONLY
                            | libc::O_DIRECTORY
                            | libc::O_NOFOLLOW
                            | libc::O_CLOEXEC,
                    )
                };
                if fd < 0 {
                    return Err(no_follow_error(
                        io::Error::last_os_error(),
                        "debug log root is a symlink",
                    ));
                }
                // SAFETY: `fd` is the fresh open result and has no other owner.
                unsafe { File::from_raw_fd(fd) }
            };
            if !file.metadata()?.is_dir() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "debug log root is not a directory",
                ));
            }
            if create {
                // File::set_permissions is fchmod(2), so this cannot be
                // redirected by replacing the root pathname.
                file.set_permissions(std::fs::Permissions::from_mode(0o700))?;
            }
            Ok(Self {
                file,
                #[cfg(test)]
                path: path.to_path_buf(),
            })
        }

        #[cfg(test)]
        pub fn path(&self) -> &Path {
            &self.path
        }
    }

    fn open_directory_at(directory: libc::c_int, name: &CStr) -> io::Result<File> {
        // SAFETY: valid parent FD and live NUL-terminated simple final name.
        // O_NOFOLLOW pins the final component; success returns a unique FD.
        let fd = unsafe {
            libc::openat(
                directory,
                name.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(no_follow_error(
                io::Error::last_os_error(),
                "debug log root is a symlink",
            ));
        }
        // SAFETY: `fd` is the fresh openat result and has no other owner.
        Ok(unsafe { File::from_raw_fd(fd) })
    }

    pub struct DirectoryEntries {
        dir: *mut libc::DIR,
    }

    impl Iterator for DirectoryEntries {
        type Item = io::Result<OsString>;

        fn next(&mut self) -> Option<Self::Item> {
            loop {
                clear_errno();
                // SAFETY: `dir` is a live DIR stream owned by this iterator and
                // `readdir` is called through its exclusive `&mut self` borrow.
                let entry = unsafe { libc::readdir(self.dir) };
                if entry.is_null() {
                    let error = io::Error::last_os_error();
                    return (error.raw_os_error() != Some(0)).then_some(Err(error));
                }
                // SAFETY: a non-null `readdir` result points to an entry owned by
                // the live stream; `d_name` is NUL-terminated. Copy the bytes
                // before another call can invalidate the entry.
                let name = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) };
                // Match std::fs::read_dir: dot entries are not part of the
                // caller's enumeration bound.
                if name.to_bytes() == b"." || name.to_bytes() == b".." {
                    continue;
                }
                return Some(Ok(OsStr::from_bytes(name.to_bytes()).to_os_string()));
            }
        }
    }

    impl Drop for DirectoryEntries {
        fn drop(&mut self) {
            // SAFETY: this object uniquely owns the DIR stream created by
            // `fdopendir`; closing it also closes the fresh directory FD.
            unsafe {
                libc::closedir(self.dir);
            }
        }
    }

    pub fn entries(root: &LogRoot) -> io::Result<DirectoryEntries> {
        let dot = cstring(b".")?;
        // Open a fresh description for `.` relative to the pinned root. A
        // plain dup would share the directory offset with the original FD and
        // could make a later walk inherit an earlier walk's position.
        // SAFETY: valid directory FD and static NUL-terminated dot name; a
        // successful new FD is independently owned and wrapped by fdopendir.
        let fd = unsafe {
            libc::openat(
                root.file.as_raw_fd(),
                dot.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: on success `fdopendir` takes ownership of `fd`, which is a
        // valid open directory FD. On failure we retain and close it.
        let dir = unsafe { libc::fdopendir(fd) };
        if dir.is_null() {
            let error = io::Error::last_os_error();
            // SAFETY: `fdopendir` failed, so it did not take ownership.
            unsafe {
                libc::close(fd);
            }
            return Err(error);
        }
        Ok(DirectoryEntries { dir })
    }

    pub fn inspect_at(root: &LogRoot, name: &str) -> io::Result<Option<InspectedEntry>> {
        let name_c = cstring(name.as_bytes())?;
        // SAFETY: all-zero is a valid initial representation for C `stat`,
        // which `fstatat` initializes on success.
        let mut stat: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: the root FD and NUL-terminated simple name are valid; the
        // output pointer is writable and AT_SYMLINK_NOFOLLOW pins the lookup.
        let result = unsafe {
            libc::fstatat(
                root.file.as_raw_fd(),
                name_c.as_ptr(),
                &mut stat,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        if result != 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::NotFound {
                return Ok(None);
            }
            return Err(error);
        }
        let kind = match stat.st_mode & libc::S_IFMT {
            libc::S_IFREG => EntryKind::Regular,
            libc::S_IFLNK => EntryKind::Symlink,
            _ => EntryKind::Other,
        };
        Ok(Some(InspectedEntry {
            kind,
            identity: identity_from_stat(&stat),
        }))
    }

    pub fn identity_of(file: &File) -> io::Result<FileIdentity> {
        let metadata = file.metadata()?;
        Ok(FileIdentity {
            device: metadata.dev(),
            inode: metadata.ino(),
        })
    }

    pub fn open_read_at(
        root: &LogRoot,
        name: &str,
        expected: FileIdentity,
    ) -> io::Result<Option<File>> {
        #[cfg(test)]
        super::run_test_hook(TestHookPoint::BeforeReadOpen, root.path(), name);
        let name_c = cstring(name.as_bytes())?;
        // O_NONBLOCK prevents a substituted FIFO from blocking before fstat;
        // regular-file reads are unaffected by this flag.
        // SAFETY: valid directory FD and NUL-terminated simple name; a
        // successful new FD is wrapped exactly once below.
        let fd = unsafe {
            libc::openat(
                root.file.as_raw_fd(),
                name_c.as_ptr(),
                libc::O_RDONLY
                    | libc::O_NOFOLLOW
                    | libc::O_CLOEXEC
                    | libc::O_NONBLOCK,
                0o600,
            )
        };
        if fd < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::NotFound
                || error.raw_os_error() == Some(libc::ELOOP)
            {
                return Ok(None);
            }
            return Err(error);
        }
        // SAFETY: `fd` is the fresh openat result and has no other owner.
        let file = unsafe { File::from_raw_fd(fd) };
        #[cfg(test)]
        super::run_test_hook(TestHookPoint::AfterReadOpen, root.path(), name);
        let metadata = file.metadata()?;
        if !metadata.file_type().is_file() {
            return Ok(None);
        }
        let identity = FileIdentity {
            device: metadata.dev(),
            inode: metadata.ino(),
        };
        if identity != expected {
            return Ok(None);
        }
        Ok(Some(file))
    }

    /// Open an append handle relative to `root`. `Some(identity)` opens only
    /// that existing inode; `None` uses O_CREAT|O_EXCL for a fresh active file.
    pub fn open_append_at(
        root: &LogRoot,
        name: &str,
        expected: Option<FileIdentity>,
    ) -> io::Result<File> {
        #[cfg(test)]
        super::run_test_hook(TestHookPoint::BeforeAppendOpen, root.path(), name);
        let name_c = cstring(name.as_bytes())?;
        let mut flags = libc::O_WRONLY
            | libc::O_APPEND
            | libc::O_NOFOLLOW
            | libc::O_CLOEXEC
            | libc::O_NONBLOCK;
        if expected.is_none() {
            flags |= libc::O_CREAT | libc::O_EXCL;
        }
        // SAFETY: valid directory FD and NUL-terminated simple name. The mode
        // is supplied for the O_CREAT case; success returns a uniquely owned FD.
        let fd = unsafe {
            libc::openat(root.file.as_raw_fd(), name_c.as_ptr(), flags, 0o600)
        };
        if fd < 0 {
            return Err(no_follow_error(
                io::Error::last_os_error(),
                "runtime debug log active path is a symlink",
            ));
        }
        // SAFETY: `fd` is the fresh openat result and has no other owner.
        let file = unsafe { File::from_raw_fd(fd) };
        let metadata = file.metadata()?;
        if !metadata.file_type().is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "runtime debug log active path is not a regular file",
            ));
        }
        let identity = FileIdentity {
            device: metadata.dev(),
            inode: metadata.ino(),
        };
        if expected.is_some_and(|expected| expected != identity) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "runtime debug log active path changed identity during open",
            ));
        }
        // Re-assert 0600 through the opened handle, never through its name.
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        Ok(file)
    }

    pub fn remove_regular_at(
        root: &LogRoot,
        name: &str,
        expected: FileIdentity,
    ) -> io::Result<()> {
        #[cfg(test)]
        super::run_test_hook(TestHookPoint::BeforeRotationRemove, root.path(), name);
        let Some(entry) = inspect_at(root, name)? else {
            return Ok(());
        };
        if regular_identity(&entry, name)? != expected {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "rotated debug log changed identity before deletion",
            ));
        }
        let name_c = cstring(name.as_bytes())?;
        // SAFETY: valid directory FD and simple NUL-terminated name. unlinkat
        // removes the name itself and never follows a substituted symlink.
        let result = unsafe { libc::unlinkat(root.file.as_raw_fd(), name_c.as_ptr(), 0) };
        if result != 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::NotFound {
                return Ok(());
            }
            return Err(error);
        }
        Ok(())
    }

    pub fn rename_regular_at(
        root: &LogRoot,
        from: &str,
        to: &str,
        expected: FileIdentity,
    ) -> io::Result<()> {
        #[cfg(test)]
        super::run_test_hook(TestHookPoint::BeforeRotationRename, root.path(), from);
        let entry = inspect_at(root, from)?.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                "rotated debug log source disappeared",
            )
        })?;
        if regular_identity(&entry, from)? != expected {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "debug log rotation source changed identity",
            ));
        }
        if inspect_at(root, to)?.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "debug log rotation target already exists",
            ));
        }
        let from_c = cstring(from.as_bytes())?;
        let to_c = cstring(to.as_bytes())?;
        // SAFETY: one valid directory FD and two live NUL-terminated simple
        // names. renameat operates on the names themselves, not symlink targets.
        let result = unsafe {
            libc::renameat(
                root.file.as_raw_fd(),
                from_c.as_ptr(),
                root.file.as_raw_fd(),
                to_c.as_ptr(),
            )
        };
        if result != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    #[allow(
        clippy::cast_sign_loss,
        clippy::cast_lossless,
        clippy::unnecessary_cast,
        reason = "supported POSIX targets expose nonnegative device/inode integers of at most 64 bits"
    )]
    fn identity_from_stat(stat: &libc::stat) -> FileIdentity {
        FileIdentity {
            device: stat.st_dev as u64,
            inode: stat.st_ino as u64,
        }
    }

    fn cstring(bytes: &[u8]) -> io::Result<CString> {
        CString::new(bytes).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "debug log path contains an interior NUL byte",
            )
        })
    }

    fn no_follow_error(error: io::Error, message: &'static str) -> io::Error {
        if error.raw_os_error() == Some(libc::ELOOP) {
            io::Error::new(io::ErrorKind::PermissionDenied, message)
        } else {
            error
        }
    }

    #[cfg(target_os = "linux")]
    fn clear_errno() {
        // SAFETY: glibc and musl return a valid thread-local errno pointer.
        unsafe {
            *__errno_location() = 0;
        }
    }

    #[cfg(target_os = "macos")]
    fn clear_errno() {
        // SAFETY: macOS returns a valid thread-local errno pointer.
        unsafe {
            *__error() = 0;
        }
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
mod platform {
    use std::ffi::OsString;
    use std::fs::File;
    use std::io;
    use std::path::Path;

    use super::{FileIdentity, InspectedEntry};

    #[derive(Debug)]
    pub struct LogRoot;

    impl LogRoot {
        pub fn open(_path: &Path, _create: bool) -> io::Result<Self> {
            Err(unsupported())
        }
    }

    pub struct DirectoryEntries;

    impl Iterator for DirectoryEntries {
        type Item = io::Result<OsString>;

        fn next(&mut self) -> Option<Self::Item> {
            None
        }
    }

    pub fn entries(_root: &LogRoot) -> io::Result<DirectoryEntries> {
        Err(unsupported())
    }

    pub fn inspect_at(
        _root: &LogRoot,
        _name: &str,
    ) -> io::Result<Option<InspectedEntry>> {
        Err(unsupported())
    }

    pub fn identity_of(_file: &File) -> io::Result<FileIdentity> {
        Err(unsupported())
    }

    pub fn open_read_at(
        _root: &LogRoot,
        _name: &str,
        _expected: FileIdentity,
    ) -> io::Result<Option<File>> {
        Err(unsupported())
    }

    pub fn open_append_at(
        _root: &LogRoot,
        _name: &str,
        _expected: Option<FileIdentity>,
    ) -> io::Result<File> {
        Err(unsupported())
    }

    pub fn remove_regular_at(
        _root: &LogRoot,
        _name: &str,
        _expected: FileIdentity,
    ) -> io::Result<()> {
        Err(unsupported())
    }

    pub fn rename_regular_at(
        _root: &LogRoot,
        _from: &str,
        _to: &str,
        _expected: FileIdentity,
    ) -> io::Result<()> {
        Err(unsupported())
    }

    fn unsupported() -> io::Error {
        io::Error::new(
            io::ErrorKind::Unsupported,
            "secure debug-log directory-FD operations require a Linux/macOS backend or a target-specific handoff",
        )
    }
}

/// Accumulates omissions: every `note` sets the truncation flag and records
/// a marker line for a chronological bucket.
#[derive(Debug, Default)]
struct Omissions {
    truncated: bool,
    /// `(bucket, marker text)`. A bucket is either a candidate `sort_key`
    /// (the marker precedes that segment's kept bytes chronologically) or
    /// [`Self::HEAD`] for body-level findings (oldest side of the body).
    markers: Vec<(usize, String)>,
}

impl Omissions {
    const HEAD: usize = usize::MAX;

    fn note(&mut self, bucket: usize, text: impl Into<String>) {
        self.markers.push((bucket, text.into()));
        self.truncated = true;
    }
}

/// Read the runtime debug logs from `root` under `limits`.
///
/// Semantics (pinned in `reports/agent-runtime-debug-logs.md`):
///
/// - Files are enumerated newest-first (active, then `agent.log.1`, `.2`,
///   ...) and budgeted in that order, so under a ceiling the *newest* bytes
///   survive. The emitted body is chronological (oldest file first) so a
///   support bundle reads as a log.
/// - `after` is an exclusive cursor over the leading RFC 3339 timestamp of
///   each record's first line; continuation lines (no leading timestamp —
///   e.g. a panic backtrace written raw) belong to the preceding record and
///   share its verdict. Lines *before* any timestamped record in a file
///   cannot be placed in time: without a cursor they are kept, with a
///   cursor they are omitted and the omission is marked (never silent).
/// - Every omission sets [`DebugLogRead::truncated`] and inserts a
///   [`MARKER_PREFIX`] line at the chronological position of the gap.
///
/// # Errors
///
/// [`DebugLogReadError::Root`] when the root is missing/unreadable or holds
/// no active file, [`DebugLogReadError::Active`] when the active file cannot
/// be opened, and [`DebugLogReadError::File`] for an unreadable rotated
/// file. A file that vanishes, becomes non-regular, or changes device/inode
/// between enumeration and open — the rotation/swap race — is not an error:
/// it is marked and the response succeeds with `truncated = true`. The fixed
/// active name is independently probed through the pinned root so a bounded
/// enumeration cannot manufacture a missing-active error.
pub fn read_debug_logs(
    root: &Path,
    after: Option<DateTime<Utc>>,
    limits: &ReadLimits,
) -> Result<DebugLogRead, DebugLogReadError> {
    let directory = LogRoot::open(root, false).map_err(|source| DebugLogReadError::Root {
        root: root.to_path_buf(),
        source,
    })?;
    let enumeration = enumerate(&directory, limits).map_err(|source| DebugLogReadError::Root {
        root: root.to_path_buf(),
        source,
    })?;
    read_debug_logs_open(root, &directory, after, limits, enumeration)
}

/// Test-only entry order injection. The production path uses the fresh relative
/// directory-FD stream; this helper drives the identical enumeration/read
/// logic with deterministic names so bound behavior cannot depend on readdir
/// order in a fixture filesystem.
#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
fn read_debug_logs_with_order(
    root: &Path,
    after: Option<DateTime<Utc>>,
    limits: &ReadLimits,
    entries: Vec<OsString>,
) -> Result<DebugLogRead, DebugLogReadError> {
    let directory = LogRoot::open(root, false).map_err(|source| DebugLogReadError::Root {
        root: root.to_path_buf(),
        source,
    })?;
    let enumeration = enumerate_iter(&directory, limits, entries.into_iter().map(Ok)).map_err(
        |source| DebugLogReadError::Root {
            root: root.to_path_buf(),
            source,
        },
    )?;
    read_debug_logs_open(root, &directory, after, limits, enumeration)
}

fn read_debug_logs_open(
    root: &Path,
    directory: &LogRoot,
    after: Option<DateTime<Utc>>,
    limits: &ReadLimits,
    enumeration: Enumeration,
) -> Result<DebugLogRead, DebugLogReadError> {
    let mut omissions = Omissions::default();
    let Enumeration {
        mut candidates,
        refused_entries,
        directory_bound_hit,
        inspected_entries,
    } = enumeration;

    if refused_entries > 0 {
        omissions.note(
            Omissions::HEAD,
            format!(
                "REFUSED_ENTRY: {refused_entries} non-regular entry at a debug log name was skipped"
            ),
        );
    }
    if directory_bound_hit {
        // Reuse the coordinated FILE_COUNT_OMITTED code: no new marker
        // vocabulary is introduced on this agent-only lane. The text makes
        // clear that the unknown omitted entries may include log generations.
        omissions.note(
            Omissions::HEAD,
            format!(
                "FILE_COUNT_OMITTED: directory-entry bound hit after {inspected_entries} inspected entries; one or more uninspected entries may contain omitted debug log generations"
            ),
        );
    }

    // Probe the fixed active name directly through the same pinned root FD.
    // Its presence therefore does not depend on where readdir returned it or
    // whether the directory bound fired. A NotFound result is authoritative
    // at this no-follow probe, not an inference from a partial enumeration.
    let active = match platform::inspect_at(directory, ACTIVE_LOG_NAME) {
        Ok(Some(entry)) => match regular_identity(&entry, ACTIVE_LOG_NAME) {
            Ok(identity) => Some(Candidate {
                name: ACTIVE_LOG_NAME.to_owned(),
                rotated_index: None,
                identity,
            }),
            Err(source) => {
                return Err(DebugLogReadError::Active {
                    name: ACTIVE_LOG_NAME.to_owned(),
                    source,
                });
            }
        },
        Ok(None) => None,
        Err(source) => {
            return Err(DebugLogReadError::Active {
                name: ACTIVE_LOG_NAME.to_owned(),
                source,
            });
        }
    };
    if let Some(active) = active {
        candidates.push(active);
    }

    // Test active presence before applying the file-count bound. Even a
    // zero/injected file budget must not misreport a bounded omission as a
    // missing active file.
    if !candidates
        .iter()
        .any(|candidate| candidate.rotated_index.is_none())
    {
        return Err(DebugLogReadError::Root {
            root: root.to_path_buf(),
            source: io::Error::new(io::ErrorKind::NotFound, "no active agent.log present"),
        });
    }

    candidates.sort_by_key(Candidate::sort_key);
    // File-count bound: keep newest, mark the older tail omitted.
    if candidates.len() > limits.max_files {
        let omitted = candidates.len() - limits.max_files;
        candidates.truncate(limits.max_files);
        omissions.note(
            Omissions::HEAD,
            format!("FILE_COUNT_OMITTED: {omitted} older debug log files were beyond the file-count bound"),
        );
    }

    // Read + cursor-filter every candidate newest-first, accumulating the
    // newest bytes against the combined budget as we go.
    let mut segments: Vec<Segment> = Vec::new();
    let mut used: u64 = 0;
    let mut oldest_existing: Option<DateTime<Utc>> = None;
    for candidate in &candidates {
        let is_active = candidate.rotated_index.is_none();
        let content = match read_candidate(directory, candidate, limits) {
            Ok(Some(content)) => content,
            Ok(None) => {
                // Vanished or was swapped mid-read (rotation race, or a
                // symlink planted after enumeration): honest marker, the
                // response still succeeds truncated.
                omissions.note(
                    candidate.sort_key(),
                    format!(
                        "FILE_VANISHED: {} disappeared or became unreadable during the read",
                        candidate.name
                    ),
                );
                continue;
            }
            Err(error) if is_active => {
                return Err(DebugLogReadError::Active {
                    name: candidate.name.clone(),
                    source: error,
                });
            }
            Err(error) => {
                return Err(DebugLogReadError::File {
                    name: candidate.name.clone(),
                    source: error,
                });
            }
        };
        if content.head_omitted_bytes > 0 {
            omissions.note(
                candidate.sort_key(),
                format!(
                    "CEILING_OMITTED: {} older byte(s) at the head of {} exceeded the per-file read ceiling",
                    content.head_omitted_bytes, candidate.name
                ),
            );
        }
        let (kept, unplaceable) = filter_by_cursor(&content.bytes, after);
        // Retention accounting uses the PRE-cursor content: only when even
        // the oldest record physically present postdates the cursor can a
        // writer-deleted generation have held records the caller asked for.
        if let Some(first) = content
            .bytes
            .split(|b| *b == b'\n')
            .find_map(|line| leading_timestamp(line))
            && oldest_existing.is_none_or(|existing| first < existing)
        {
            oldest_existing = Some(first);
        }
        if unplaceable > 0 {
            omissions.note(
                candidate.sort_key(),
                format!(
                    "CURSOR_OMITTED: {unplaceable} line(s) before any timestamped record could not satisfy the after cursor in {}",
                    candidate.name
                ),
            );
        }
        if kept.is_empty() {
            continue;
        }
        let len = u64::try_from(kept.len()).unwrap_or(u64::MAX);
        if used.saturating_add(len) <= limits.combined_max_bytes {
            used = used.saturating_add(len);
            segments.push(Segment {
                sort_key: candidate.sort_key(),
                bytes: kept,
            });
            continue;
        }
        let remaining = limits.combined_max_bytes.saturating_sub(used);
        if remaining == 0 {
            omissions.note(
                Omissions::HEAD,
                format!(
                    "BUDGET_OMITTED: {} and every older debug log file exceeded the combined response ceiling",
                    candidate.name
                ),
            );
            break;
        }
        // Partial fit: keep this (oldest kept) file's newest bytes that fit,
        // dropping its oldest whole lines.
        let (kept, dropped) = take_newest_within(&kept, remaining);
        used = used.saturating_add(u64::try_from(kept.len()).unwrap_or(0));
        segments.push(Segment {
            sort_key: candidate.sort_key(),
            bytes: kept,
        });
        omissions.note(
            candidate.sort_key(),
            format!(
                "BUDGET_OMITTED: {dropped} older line(s) of {} exceeded the combined response ceiling",
                candidate.name
            ),
        );
        omissions.note(
            Omissions::HEAD,
            "BUDGET_OMITTED: every debug log file older than this response's oldest segment exceeded the combined response ceiling",
        );
    }

    // Retention-omission honesty: when the caller asked for a window older
    // than anything retained and the store is at its retention bound, say
    // so. "At retention bound" = the oldest retained generation name
    // exists, meaning the writer has already deleted at least one
    // generation before it.
    if let Some(cursor) = after {
        let retention_name = format!("{ROTATED_LOG_PREFIX}{DEFAULT_MAX_ROTATED_FILES}");
        let retention_full = platform::inspect_at(directory, &retention_name)
            .is_ok_and(|entry| entry.is_some_and(|entry| entry.kind == EntryKind::Regular));
        if retention_full && oldest_existing.is_some_and(|seen| seen > cursor) {
            omissions.note(
                Omissions::HEAD,
                "RETENTION_OMITTED: the after cursor predates the oldest retained debug log generation",
            );
        }
    }

    // Assemble chronologically: oldest segment first (largest sort key).
    // Markers belonging to a kept segment precede that segment's bytes;
    // HEAD-bucket markers and markers whose segment contributed no bytes
    // (vanished, fully budget-omitted) join the body head, which is the
    // chronologically oldest side of the response.
    segments.sort_by(|a, b| b.sort_key.cmp(&a.sort_key));
    let present: Vec<usize> = segments.iter().map(|segment| segment.sort_key).collect();
    let mut head: Vec<u8> = Vec::new();
    for (bucket, text) in &omissions.markers {
        if *bucket == Omissions::HEAD || !present.contains(bucket) {
            push_marker(&mut head, text);
        }
    }
    let mut body = head;
    for segment in &segments {
        for (bucket, text) in &omissions.markers {
            if *bucket == segment.sort_key {
                push_marker(&mut body, text);
            }
        }
        body.extend_from_slice(&segment.bytes);
        if !body.ends_with(b"\n") {
            body.push(b'\n');
        }
    }
    Ok(DebugLogRead {
        body,
        truncated: omissions.truncated,
    })
}

#[derive(Debug)]
struct Segment {
    sort_key: usize,
    bytes: Vec<u8>,
}

fn push_marker(body: &mut Vec<u8>, text: &str) {
    body.extend_from_slice(MARKER_PREFIX.as_bytes());
    body.extend_from_slice(text.as_bytes());
    body.push(b'\n');
}

/// Enumerate matching files through a fresh relative handle for the pinned root.
/// Refused entries are matching rotated names that are symlinks or otherwise
/// non-regular. The fixed active name is probed separately by the caller so a
/// partial directory walk can never hide it.
fn enumerate(root: &LogRoot, limits: &ReadLimits) -> io::Result<Enumeration> {
    enumerate_iter(root, limits, platform::entries(root)?)
}

fn enumerate_iter(
    root: &LogRoot,
    limits: &ReadLimits,
    entries: impl IntoIterator<Item = io::Result<OsString>>,
) -> io::Result<Enumeration> {
    let mut candidates = Vec::new();
    let mut refused = 0usize;
    let mut scanned = 0usize;
    let mut directory_bound_hit = false;
    for entry in entries {
        let file_name = entry?;
        // One look-ahead name distinguishes "exactly at the bound" from
        // "more entries exist". It is not classified or metadata-inspected.
        if scanned == limits.max_dir_entries {
            directory_bound_hit = true;
            break;
        }
        scanned += 1;
        let Some(name) = file_name.to_str() else {
            continue;
        };
        let Some(rotated_index) = classify_name(name) else {
            continue;
        };
        if rotated_index.is_none() {
            // Active presence/identity comes from the direct no-follow probe,
            // independent of enumeration position and bound hits.
            continue;
        }
        let inspected = platform::inspect_at(root, name)?.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                format!("debug log entry {name} vanished during enumeration"),
            )
        })?;
        if inspected.kind != EntryKind::Regular {
            // Symlink, directory, fifo... planted at a debug-log name.
            refused += 1;
            continue;
        }
        candidates.push(Candidate {
            name: name.to_owned(),
            rotated_index,
            identity: inspected.identity,
        });
    }
    Ok(Enumeration {
        candidates,
        refused_entries: refused,
        directory_bound_hit,
        inspected_entries: scanned,
    })
}

/// Read one candidate's newest `limits.active_max_bytes` tail. `Ok(None)`
/// means the file vanished, turned non-regular, or changed device/inode before
/// or during open. The no-follow open and opened-handle check are one pinned
/// root-FD operation; the caller marks every such omission.
fn read_candidate(
    root: &LogRoot,
    candidate: &Candidate,
    limits: &ReadLimits,
) -> io::Result<Option<ContentSlice>> {
    let Some(mut file) = platform::open_read_at(root, &candidate.name, candidate.identity)? else {
        return Ok(None);
    };
    let size = file.metadata()?.len();
    let ceiling = limits.active_max_bytes;
    let mut head_omitted_bytes = size.saturating_sub(ceiling);
    if head_omitted_bytes > 0 {
        file.seek(io::SeekFrom::Start(head_omitted_bytes))?;
    }
    // The read budget is `min(size, ceiling)`; the ceilings are far below
    // any address space, so a counterexample is a configuration error,
    // never silent truncation.
    let budget = usize::try_from(std::cmp::min(size, ceiling)).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "debug log read ceiling exceeds addressable memory",
        )
    })?;
    let mut bytes = Vec::with_capacity(budget);
    let mut buffer = vec![0u8; 64 * 1024];
    while bytes.len() < budget {
        let want = std::cmp::min(budget - bytes.len(), buffer.len());
        let read = file.read(&mut buffer[..want])?;
        if read == 0 {
            break;
        }
        bytes.extend_from_slice(&buffer[..read]);
    }
    // Align to the first complete line: a partial leading line belongs to
    // the omitted head region (its first half is gone by construction).
    if head_omitted_bytes > 0 {
        if let Some(newline) = bytes.iter().position(|b| *b == b'\n') {
            head_omitted_bytes =
                head_omitted_bytes.saturating_add(u64::try_from(newline).unwrap_or(u64::MAX) + 1);
            bytes.drain(..=newline);
        } else {
            // One line spanning the whole tail: nothing whole to emit.
            head_omitted_bytes =
                head_omitted_bytes.saturating_add(u64::try_from(bytes.len()).unwrap_or(u64::MAX));
            bytes.clear();
        }
    }
    Ok(Some(ContentSlice {
        bytes,
        head_omitted_bytes,
    }))
}

#[derive(Debug)]
struct ContentSlice {
    bytes: Vec<u8>,
    head_omitted_bytes: u64,
}

/// Apply the exclusive `after` cursor over record starts, keeping line
/// structure byte-exact. Returns the kept bytes and the count of
/// unplaceable leading lines omitted (which the caller marks).
fn filter_by_cursor(bytes: &[u8], after: Option<DateTime<Utc>>) -> (Vec<u8>, usize) {
    let Some(cursor) = after else {
        return (bytes.to_vec(), 0);
    };
    let mut kept: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut unplaceable = 0usize;
    // A record starts at a line with a leading timestamp; continuation
    // lines ride the current record. Leading lines before the first record
    // start are unplaceable with a cursor.
    let mut in_record: Option<bool> = None;
    for line in split_lines(bytes) {
        match leading_timestamp(line) {
            Some(ts) => {
                let keep = ts > cursor;
                in_record = Some(keep);
                if keep {
                    kept.extend_from_slice(line);
                }
            }
            None => match in_record {
                Some(true) => kept.extend_from_slice(line),
                Some(false) => {}
                None => unplaceable += 1,
            },
        }
    }
    (kept, unplaceable)
}

/// Split into line slices *including* the trailing `\n` of each line so the
/// kept bytes reassemble byte-exactly.
fn split_lines(bytes: &[u8]) -> Vec<&[u8]> {
    let mut lines = Vec::new();
    let mut start = 0usize;
    for (index, byte) in bytes.iter().enumerate() {
        if *byte == b'\n' {
            lines.push(&bytes[start..=index]);
            start = index + 1;
        }
    }
    if start < bytes.len() {
        lines.push(&bytes[start..]);
    }
    lines
}

/// Parse the leading whitespace-delimited token of `line` as RFC 3339.
fn leading_timestamp(line: &[u8]) -> Option<DateTime<Utc>> {
    let text = std::str::from_utf8(line).ok()?;
    let token = text.split_whitespace().next()?;
    let parsed = DateTime::parse_from_rfc3339(token).ok()?;
    Some(parsed.with_timezone(&Utc))
}

/// Keep the newest `limit` bytes of `bytes`, cut at a whole-line boundary;
/// returns the kept bytes and how many whole lines were dropped from the
/// front.
fn take_newest_within(bytes: &[u8], limit: u64) -> (Vec<u8>, usize) {
    let total = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    if total <= limit {
        return (bytes.to_vec(), 0);
    }
    let skip = usize::try_from(total - limit).unwrap_or(bytes.len());
    let mut dropped = 0usize;
    let mut offset = 0usize;
    for line in split_lines(bytes) {
        let line_len = line.len();
        if offset >= skip {
            return (bytes[offset..].to_vec(), dropped);
        }
        offset += line_len;
        dropped += 1;
    }
    // skip beyond every line: nothing whole remains.
    (Vec::new(), dropped)
}

#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
mod tests {
    use super::*;

    fn temp_root(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "libredev-debuglogs-{label}-{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).expect("temp root");
        dir
    }

    fn write_named(root: &Path, name: &str, body: &str) {
        std::fs::write(root.join(name), body).expect("write fixture");
    }

    fn ordered_names(names: &[&str]) -> Vec<OsString> {
        names.iter().map(|name| OsString::from(*name)).collect()
    }

    fn candidate_at(directory: &LogRoot, name: &str, rotated_index: Option<usize>) -> Candidate {
        let identity = platform::inspect_at(directory, name)
            .expect("inspect candidate")
            .expect("candidate exists")
            .identity;
        Candidate {
            name: name.to_owned(),
            rotated_index,
            identity,
        }
    }

    fn swap_with_symlink(root: &Path, name: &str, preserved: &str, target: &Path) {
        std::fs::rename(root.join(name), root.join(preserved)).expect("preserve original inode");
        std::os::unix::fs::symlink(target, root.join(name)).expect("plant swapped symlink");
    }

    fn read_body(root: &Path, after: Option<&str>, limits: &ReadLimits) -> DebugLogRead {
        let cursor = after.map(|value| {
            DateTime::parse_from_rfc3339(value)
                .expect("fixture cursor")
                .with_timezone(&Utc)
        });
        read_debug_logs(root, cursor, limits).expect("read succeeds")
    }

    fn mode_of(path: &Path) -> u32 {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    // -- name grammar --------------------------------------------------------

    #[test]
    fn classifies_only_the_exact_name_grammar() {
        assert_eq!(classify_name("agent.log"), Some(None));
        assert_eq!(classify_name("agent.log.1"), Some(Some(1)));
        assert_eq!(classify_name("agent.log.42"), Some(Some(42)));
        // Not data: other files (script logs), zero index, non-numeric or
        // over-long indices, traversal-looking names.
        assert_eq!(classify_name("script-1234.log"), None);
        assert_eq!(classify_name("agent.log.0"), None);
        assert_eq!(classify_name("agent.log."), None);
        assert_eq!(classify_name("agent.log.1x"), None);
        assert_eq!(classify_name("agent.log.99999"), None);
        assert_eq!(classify_name("agent.log.1/../evil"), None);
        assert_eq!(classify_name("agent.logk"), None);
    }

    // -- write side ------------------------------------------------------------

    #[test]
    fn rotation_bounds_files_and_keeps_newest_generations() {
        let root = temp_root("rotate");
        let writer = RuntimeLogWriter::create(
            &root,
            RotationConfig {
                active_max_bytes: 500,
                max_rotated_files: 3,
            },
        )
        .expect("writer");
        // Write far past several rotation thresholds. 60 * 100 bytes > 6000.
        for n in 0..60 {
            writer
                .write_event(format!("record {n:02} {}\n", "x".repeat(80)).as_bytes())
                .expect("append");
        }
        let names: Vec<String> = std::fs::read_dir(&root)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_str().unwrap().to_owned())
            .collect();
        let mut expected = vec!["agent.log".to_owned()];
        expected.extend((1..=3).map(|i| format!("agent.log.{i}")));
        assert_eq!(names.len(), 4, "exactly active + {expected:?}: {names:?}");
        for name in &expected {
            assert!(names.contains(name), "missing {name} in {names:?}");
            // Retention bound: nothing older than the oldest generation.
            assert!(!names.contains(&"agent.log.4".to_owned()));
        }
        // The active file respects the ceiling on next flush.
        assert!(writer.active_size().expect("size") <= 600);
        // Rotated generations are ordered: .1 newest. `.1` must contain the
        // highest record numbers written so far, `.3` the lowest of the
        // retained set.
        let one = std::fs::read_to_string(root.join("agent.log.1")).expect("rotated .1");
        let three = std::fs::read_to_string(root.join("agent.log.3")).expect("rotated .3");
        assert!(one.contains("record 5"), "newest rotated: {one}");
        assert!(
            !three.contains("record 5"),
            "stale generation is not newest"
        );
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn rotation_preserves_byte_order_across_the_seam() {
        let root = temp_root("rotate-order");
        let writer = RuntimeLogWriter::create(
            &root,
            RotationConfig {
                active_max_bytes: 100,
                max_rotated_files: 5,
            },
        )
        .expect("writer");
        for n in 0..20 {
            writer
                .write_event(format!("line {n:02}\n").as_bytes())
                .expect("append");
        }
        let combined = read_debug_logs(&root, None, &ReadLimits::default())
            .expect("read")
            .body;
        let text = String::from_utf8(combined).expect("utf-8");
        let positions: Vec<usize> = (0..20)
            .map(|n| {
                text.find(&format!("line {n:02}"))
                    .unwrap_or_else(|| panic!("line {n:02} missing from {text}"))
            })
            .collect();
        assert!(
            positions.windows(2).all(|pair| pair[0] < pair[1]),
            "chronological across rotation boundaries: {text}"
        );
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn files_and_directory_are_owner_only() {
        let parent = temp_root("perm");
        // A hostile umask must not widen the mode: set it on a per-process
        // basis only in the writer itself, so assert the explicit modes.
        let root = parent.join("runtime");
        let writer = RuntimeLogWriter::create(&root, RotationConfig::default()).expect("writer");
        writer.write_event(b"one\n").expect("append");
        writer.write_event(b"two\n").expect("append");
        assert_eq!(mode_of(&root), 0o700, "log root is owner-only");
        assert_eq!(mode_of(&root.join(ACTIVE_LOG_NAME)), 0o600, "active file");
        // Force a rotation and check the rotated generation too.
        let writer = RuntimeLogWriter::create(
            &root,
            RotationConfig {
                active_max_bytes: 1,
                max_rotated_files: 3,
            },
        )
        .expect("reopen");
        writer.write_event(b"rotate me\n").expect("append");
        writer.write_event(b"after\n").expect("append");
        assert_eq!(mode_of(&root.join("agent.log.1")), 0o600, "rotated file");
        let _ = std::fs::remove_dir_all(parent);
    }

    #[test]
    fn writer_refuses_a_planted_symlink_at_the_active_path() {
        let root = temp_root("symlink-write");
        std::fs::create_dir_all(&root).expect("root");
        let outside = temp_root("symlink-target");
        let target = outside.join("victim.log");
        std::fs::write(&target, "not yours\n").expect("target");
        std::os::unix::fs::symlink(&target, root.join(ACTIVE_LOG_NAME)).expect("symlink");
        let error = RuntimeLogWriter::create(&root, RotationConfig::default())
            .expect_err("symlinked active path must be refused");
        assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
        assert_eq!(
            std::fs::read_to_string(&target).expect("untouched"),
            "not yours\n"
        );
        let _ = std::fs::remove_dir_all(root);
        let _ = std::fs::remove_dir_all(outside);
    }

    #[test]
    fn writer_reopen_refuses_a_symlink_swap_at_append_open() {
        let root = temp_root("reopen-swap");
        let outside = temp_root("reopen-swap-target");
        let target = outside.join("victim.log");
        std::fs::write(&target, "DO-NOT-APPEND\n").expect("target");
        write_named(&root, ACTIVE_LOG_NAME, "original\n");
        let target_hook = target.clone();
        set_test_hook(move |point, root, name| {
            assert_eq!(point, TestHookPoint::BeforeAppendOpen);
            assert_eq!(name, ACTIVE_LOG_NAME);
            swap_with_symlink(root, name, "original.log", &target_hook);
        });

        let error = RuntimeLogWriter::create(&root, RotationConfig::default())
            .expect_err("the swapped active name must not be opened");
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(
            std::fs::read_to_string(&target).expect("untouched target"),
            "DO-NOT-APPEND\n"
        );
        assert_eq!(
            std::fs::read_to_string(root.join("original.log")).expect("original inode"),
            "original\n"
        );
        let _ = std::fs::remove_dir_all(root);
        let _ = std::fs::remove_dir_all(outside);
    }

    #[test]
    fn writer_reopen_detects_a_regular_file_inode_swap_at_open() {
        let root = temp_root("reopen-inode-swap");
        let outside = temp_root("reopen-inode-target");
        let replacement = outside.join("replacement.log");
        std::fs::write(&replacement, "replacement\n").expect("replacement");
        write_named(&root, ACTIVE_LOG_NAME, "original\n");
        set_test_hook(move |point, root, name| {
            assert_eq!(point, TestHookPoint::BeforeAppendOpen);
            assert_eq!(name, ACTIVE_LOG_NAME);
            std::fs::rename(root.join(name), root.join("original.log")).expect("preserve original");
            std::fs::rename(&replacement, root.join(name)).expect("swap regular inode");
        });

        let error = RuntimeLogWriter::create(&root, RotationConfig::default())
            .expect_err("a different regular inode must not be accepted");
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(
            std::fs::read_to_string(root.join(ACTIVE_LOG_NAME)).expect("replacement"),
            "replacement\n"
        );
        assert_eq!(
            std::fs::read_to_string(root.join("original.log")).expect("original inode"),
            "original\n"
        );
        let _ = std::fs::remove_dir_all(root);
        let _ = std::fs::remove_dir_all(outside);
    }

    #[test]
    fn writer_refuses_a_symlink_swap_before_append() {
        let root = temp_root("append-swap");
        let outside = temp_root("append-swap-target");
        let target = outside.join("victim.log");
        std::fs::write(&target, "DO-NOT-APPEND\n").expect("target");
        let writer = RuntimeLogWriter::create(&root, RotationConfig::default()).expect("writer");
        writer.write_event(b"original\n").expect("initial append");
        let target_hook = target.clone();
        set_test_hook(move |point, root, name| {
            assert_eq!(point, TestHookPoint::BeforeAppend);
            assert_eq!(name, ACTIVE_LOG_NAME);
            swap_with_symlink(root, name, "original.log", &target_hook);
        });

        let error = writer
            .write_event(b"must not escape\n")
            .expect_err("final identity check refuses the swap");
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(
            std::fs::read_to_string(&target).expect("untouched target"),
            "DO-NOT-APPEND\n"
        );
        assert_eq!(
            std::fs::read_to_string(root.join("original.log")).expect("original inode"),
            "original\n"
        );
        let _ = std::fs::remove_dir_all(root);
        let _ = std::fs::remove_dir_all(outside);
    }

    #[test]
    fn rotation_refuses_an_active_symlink_swap_before_rename() {
        let root = temp_root("rotation-active-swap");
        let outside = temp_root("rotation-active-target");
        let target = outside.join("victim.log");
        std::fs::write(&target, "DO-NOT-RENAME\n").expect("target");
        let writer = RuntimeLogWriter::create(
            &root,
            RotationConfig {
                active_max_bytes: 1,
                max_rotated_files: 3,
            },
        )
        .expect("writer");
        writer.write_event(b"original\n").expect("initial append");
        let target_hook = target.clone();
        set_test_hook(move |point, root, name| {
            assert_eq!(point, TestHookPoint::BeforeRotationRename);
            assert_eq!(name, ACTIVE_LOG_NAME);
            swap_with_symlink(root, name, "original.log", &target_hook);
        });

        let error = writer
            .write_event(b"must not escape\n")
            .expect_err("rotation source identity changed");
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(
            std::fs::read_to_string(&target).expect("untouched target"),
            "DO-NOT-RENAME\n"
        );
        assert_eq!(
            std::fs::read_to_string(root.join("original.log")).expect("original inode"),
            "original\n"
        );
        let _ = std::fs::remove_dir_all(root);
        let _ = std::fs::remove_dir_all(outside);
    }

    #[test]
    fn rotation_degrades_without_appending_through_a_rotated_symlink_swap() {
        let root = temp_root("rotation-rotated-swap");
        let outside = temp_root("rotation-rotated-target");
        let target = outside.join("victim.log");
        std::fs::write(&target, "DO-NOT-RENAME\n").expect("target");
        let writer = RuntimeLogWriter::create(
            &root,
            RotationConfig {
                active_max_bytes: 1,
                max_rotated_files: 2,
            },
        )
        .expect("writer");
        writer.write_event(b"one\n").expect("one");
        writer.write_event(b"two\n").expect("first rotation");
        let target_hook = target.clone();
        set_test_hook(move |point, root, name| {
            assert_eq!(point, TestHookPoint::BeforeRotationRename);
            assert_eq!(name, "agent.log.1");
            swap_with_symlink(root, name, "original.log", &target_hook);
        });

        let degraded = writer
            .write_event(b"three\n")
            .expect("active inode remains confined")
            .expect("rotation degradation is returned");
        assert!(degraded.contains("agent.log.1"), "{degraded}");
        assert_eq!(
            std::fs::read_to_string(&target).expect("untouched target"),
            "DO-NOT-RENAME\n"
        );
        let active = std::fs::read_to_string(root.join(ACTIVE_LOG_NAME)).expect("active");
        assert!(active.contains("two\n") && active.contains("three\n"), "{active}");
        assert!(!active.contains("DO-NOT-RENAME"));
        let _ = std::fs::remove_dir_all(root);
        let _ = std::fs::remove_dir_all(outside);
    }

    #[test]
    fn rotation_delete_refuses_a_symlink_swap_without_touching_its_target() {
        let root = temp_root("rotation-delete-swap");
        let outside = temp_root("rotation-delete-target");
        let target = outside.join("victim.log");
        std::fs::write(&target, "DO-NOT-DELETE\n").expect("target");
        let writer = RuntimeLogWriter::create(
            &root,
            RotationConfig {
                active_max_bytes: 1,
                max_rotated_files: 1,
            },
        )
        .expect("writer");
        writer.write_event(b"one\n").expect("one");
        writer.write_event(b"two\n").expect("first rotation");
        let target_hook = target.clone();
        set_test_hook(move |point, root, name| {
            assert_eq!(point, TestHookPoint::BeforeRotationRemove);
            assert_eq!(name, "agent.log.1");
            swap_with_symlink(root, name, "original.log", &target_hook);
        });

        let degraded = writer
            .write_event(b"three\n")
            .expect("active inode remains confined")
            .expect("deletion degradation is returned");
        assert!(degraded.contains("agent.log.1"), "{degraded}");
        assert_eq!(
            std::fs::read_to_string(&target).expect("untouched target"),
            "DO-NOT-DELETE\n"
        );
        assert_eq!(
            std::fs::read_to_string(root.join("original.log")).expect("original generation"),
            "one\n"
        );
        let active = std::fs::read_to_string(root.join(ACTIVE_LOG_NAME)).expect("active");
        assert!(active.contains("two\n") && active.contains("three\n"), "{active}");
        let _ = std::fs::remove_dir_all(root);
        let _ = std::fs::remove_dir_all(outside);
    }

    #[test]
    fn rotation_reopen_refuses_a_plant_at_the_fresh_active_name() {
        let root = temp_root("rotation-reopen-swap");
        let outside = temp_root("rotation-reopen-target");
        let target = outside.join("victim.log");
        std::fs::write(&target, "DO-NOT-APPEND\n").expect("target");
        let writer = RuntimeLogWriter::create(
            &root,
            RotationConfig {
                active_max_bytes: 1,
                max_rotated_files: 3,
            },
        )
        .expect("writer");
        writer.write_event(b"original\n").expect("initial append");
        let target_hook = target.clone();
        set_test_hook(move |point, root, name| {
            assert_eq!(point, TestHookPoint::BeforeAppendOpen);
            assert_eq!(name, ACTIVE_LOG_NAME);
            std::os::unix::fs::symlink(&target_hook, root.join(name)).expect("plant fresh name");
        });

        let error = writer
            .write_event(b"must not escape\n")
            .expect_err("fresh active creation must fail closed");
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(
            std::fs::read_to_string(&target).expect("untouched target"),
            "DO-NOT-APPEND\n"
        );
        assert_eq!(
            std::fs::read_to_string(root.join("agent.log.1")).expect("rotated original"),
            "original\n"
        );
        let _ = std::fs::remove_dir_all(root);
        let _ = std::fs::remove_dir_all(outside);
    }

    // -- cursor semantics ------------------------------------------------------

    #[test]
    fn leading_timestamp_parsing_accepts_rfc3339_only() {
        let ok_z = leading_timestamp(b"2026-12-23T10:00:00.123Z INFO app: hello\n");
        assert!(ok_z.is_some());
        let ok_offset = leading_timestamp(b"2026-12-23T10:00:00+02:00 INFO app: hi\n");
        assert_eq!(
            ok_offset.map(|ts| ts.to_rfc3339()),
            Some(
                DateTime::parse_from_rfc3339("2026-12-23T10:00:00+02:00")
                    .unwrap()
                    .with_timezone(&Utc)
                    .to_rfc3339()
            )
        );
        assert!(leading_timestamp(b"INFO no timestamp here\n").is_none());
        assert!(leading_timestamp(b"2026-13-99T99:00:00Z bogus\n").is_none());
        assert!(leading_timestamp(b"\xff\xfe not utf8\n").is_none());
    }

    #[test]
    fn cursor_is_exclusive_and_continuation_lines_ride_their_record() {
        let bytes = b"2026-12-23T10:00:00Z INFO one\n2026-12-23T10:00:01Z INFO two\n  continuation of two\n2026-12-23T10:00:02Z INFO three\n";
        let cursor = DateTime::parse_from_rfc3339("2026-12-23T10:00:01Z")
            .unwrap()
            .with_timezone(&Utc);
        let (kept, unplaceable) = filter_by_cursor(bytes, Some(cursor));
        assert_eq!(unplaceable, 0);
        let text = String::from_utf8(kept).expect("utf-8");
        assert!(
            !text.contains("INFO one"),
            "records at or before the cursor are excluded: {text}"
        );
        assert!(
            !text.contains("INFO two"),
            "the cursor is exclusive (exact match dropped): {text}"
        );
        assert!(
            !text.contains("continuation of two"),
            "the continuation line rides its own (dropped) record: {text}"
        );
        assert!(text.contains("INFO three"));
    }

    #[test]
    fn unplaceable_leading_lines_are_kept_without_cursor_and_marked_with_one() {
        let bytes = b"orphan banner with no timestamp\n2026-12-23T10:00:01Z INFO after\n";
        let (kept, unplaceable) = filter_by_cursor(bytes, None);
        assert_eq!(unplaceable, 0);
        assert_eq!(kept, bytes, "without a cursor nothing is dropped");
        let cursor = DateTime::parse_from_rfc3339("2026-01-01T00:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let (kept, unplaceable) = filter_by_cursor(bytes, Some(cursor));
        assert_eq!(unplaceable, 1, "the orphan cannot satisfy the cursor");
        let text = String::from_utf8(kept).expect("utf-8");
        assert!(!text.contains("orphan"));
        assert!(text.contains("INFO after"));
    }

    #[test]
    fn take_newest_within_cuts_on_line_boundaries() {
        let bytes = b"aaaa\nbbbb\ncccc\ndddd\n";
        let (kept, dropped) = take_newest_within(bytes, 10);
        assert_eq!(kept, b"cccc\ndddd\n");
        assert_eq!(dropped, 2);
        let (kept, dropped) = take_newest_within(bytes, 100);
        assert_eq!(kept, bytes);
        assert_eq!(dropped, 0);
    }

    // -- read side ---------------------------------------------------------

    #[test]
    fn repeated_enumeration_on_one_pinned_root_starts_at_the_beginning() {
        let root = temp_root("repeat-enumeration");
        write_named(&root, ACTIVE_LOG_NAME, "2026-12-23T12:00:00Z active\n");
        write_named(&root, "agent.log.1", "2026-12-23T11:00:00Z rotated\n");
        let directory = LogRoot::open(&root, false).expect("pinned root");
        let first = enumerate(&directory, &ReadLimits::default()).expect("first walk");
        let second = enumerate(&directory, &ReadLimits::default()).expect("second walk");
        for result in [&first, &second] {
            assert!(!result.directory_bound_hit);
            assert_eq!(result.inspected_entries, 2);
            assert_eq!(result.candidates.len(), 1, "active is probed separately");
            assert_eq!(result.candidates[0].name, "agent.log.1");
        }
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn happy_path_reads_active_then_rotated_in_chronological_order() {
        let root = temp_root("order");
        write_named(&root, ACTIVE_LOG_NAME, "2026-12-23T12:00:00Z active\n");
        write_named(&root, "agent.log.1", "2026-12-23T11:00:00Z rotated-one\n");
        write_named(&root, "agent.log.2", "2026-12-23T10:00:00Z rotated-two\n");
        let outcome = read_body(&root, None, &ReadLimits::default());
        assert!(!outcome.truncated, "complete read is not truncated");
        assert!(!String::from_utf8_lossy(&outcome.body).contains(MARKER_PREFIX));
        let text = String::from_utf8(outcome.body).expect("utf-8");
        let two = text.find("rotated-two").expect("oldest first");
        let one = text.find("rotated-one").expect("then .1");
        let active = text.find("active").expect("then active");
        assert!(two < one && one < active, "chronological: {text}");
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn per_file_ceiling_keeps_the_newest_tail_and_marks_it() {
        let root = temp_root("per-file");
        write_named(
            &root,
            ACTIVE_LOG_NAME,
            "2026-12-23T10:00:00Z old-line\n2026-12-23T10:00:01Z middle-line\n2026-12-23T10:00:02Z newest-line\n",
        );
        let limits = ReadLimits {
            active_max_bytes: 40,
            ..ReadLimits::default()
        };
        let outcome = read_body(&root, None, &limits);
        let text = String::from_utf8(outcome.body).expect("utf-8");
        assert!(outcome.truncated);
        assert!(
            text.contains(&format!("{MARKER_PREFIX}CEILING_OMITTED")),
            "{text}"
        );
        assert!(!text.contains("old-line"), "head omitted: {text}");
        assert!(text.contains("newest-line"), "tail kept: {text}");
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn combined_budget_keeps_newest_files_and_marks_omissions() {
        let root = temp_root("budget");
        write_named(
            &root,
            ACTIVE_LOG_NAME,
            "2026-12-23T13:00:00Z active-aaaaaaaa\n",
        );
        write_named(
            &root,
            "agent.log.1",
            "2026-12-23T12:00:00Z rotated-one-bbbb\n",
        );
        write_named(
            &root,
            "agent.log.2",
            "2026-12-23T11:00:00Z rotated-two-cccc\n",
        );
        // Line sizes: active 37 bytes, rotated lines 38 each. A 75-byte
        // budget fits the two newest files exactly, and the third can only
        // be omitted whole (no partial line fits).
        let limits = ReadLimits {
            combined_max_bytes: 75,
            ..ReadLimits::default()
        };
        let outcome = read_body(&root, None, &limits);
        let text = String::from_utf8(outcome.body).expect("utf-8");
        assert!(outcome.truncated);
        assert!(text.contains("active-aaaaaaaa"), "newest survives: {text}");
        assert!(
            text.contains("rotated-one-bbbb"),
            "2nd newest survives: {text}"
        );
        assert!(!text.contains("rotated-two-cccc"), "oldest omitted: {text}");
        assert!(
            text.contains(&format!("{MARKER_PREFIX}BUDGET_OMITTED")),
            "{text}"
        );
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn file_count_bound_omits_older_files_with_a_marker() {
        let root = temp_root("file-count");
        write_named(&root, ACTIVE_LOG_NAME, "2026-12-23T13:00:00Z a\n");
        write_named(&root, "agent.log.1", "2026-12-23T12:00:00Z b\n");
        write_named(&root, "agent.log.2", "2026-12-23T11:00:00Z c\n");
        let limits = ReadLimits {
            max_files: 2,
            ..ReadLimits::default()
        };
        let outcome = read_body(&root, None, &limits);
        let text = String::from_utf8(outcome.body).expect("utf-8");
        assert!(outcome.truncated);
        assert!(text.contains(&format!("{MARKER_PREFIX}FILE_COUNT_OMITTED")));
        assert!(
            !text.contains(" c\n"),
            "oldest file beyond the bound: {text}"
        );
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn directory_bound_marks_truncation_with_active_in_every_enumeration_position() {
        let cases: &[(&str, &[&str], bool)] = &[
            (
                "active-first",
                &["agent.log", "agent.log.1", "filler"],
                true,
            ),
            (
                "active-middle",
                &["filler-a", "agent.log", "agent.log.1"],
                false,
            ),
            (
                "active-unseen",
                &["filler-a", "filler-b", "agent.log", "agent.log.1"],
                false,
            ),
        ];
        for (label, entries, rotated_is_enumerated) in cases {
            let root = temp_root(*label);
            write_named(&root, ACTIVE_LOG_NAME, "2026-12-23T13:00:00Z active\n");
            write_named(&root, "agent.log.1", "2026-12-23T12:00:00Z rotated\n");
            let limits = ReadLimits {
                max_dir_entries: 2,
                ..ReadLimits::default()
            };
            let outcome = read_debug_logs_with_order(
                &root,
                None,
                &limits,
                ordered_names(*entries),
            )
            .unwrap_or_else(|error| panic!("{label}: bounded active read failed: {error}"));
            let text = String::from_utf8(outcome.body).expect("utf-8");
            assert!(outcome.truncated, "{label}: bound must set truncation");
            assert!(
                text.contains(&format!("{MARKER_PREFIX}FILE_COUNT_OMITTED: directory-entry bound hit")),
                "{label}: coordinated marker missing: {text}"
            );
            assert!(text.contains("active"), "{label}: active was hidden: {text}");
            assert_eq!(
                text.contains("rotated"),
                *rotated_is_enumerated,
                "{label}: unexpected rotated visibility: {text}"
            );
            let _ = std::fs::remove_dir_all(root);
        }
    }

    #[test]
    fn exact_directory_bound_is_clean_and_a_real_missing_active_stays_an_error() {
        let root = temp_root("exact-directory-bound");
        write_named(&root, ACTIVE_LOG_NAME, "2026-12-23T13:00:00Z active\n");
        write_named(&root, "agent.log.1", "2026-12-23T12:00:00Z rotated\n");
        let limits = ReadLimits {
            max_dir_entries: 2,
            ..ReadLimits::default()
        };
        let outcome = read_debug_logs_with_order(
            &root,
            None,
            &limits,
            ordered_names(&["agent.log", "agent.log.1"]),
        )
        .expect("exact bound is not a bound hit");
        assert!(!outcome.truncated);
        let text = String::from_utf8(outcome.body).expect("utf-8");
        assert!(text.contains("active") && text.contains("rotated"), "{text}");
        assert!(!text.contains(MARKER_PREFIX), "{text}");
        let _ = std::fs::remove_dir_all(root);

        let root = temp_root("bounded-real-missing-active");
        write_named(&root, "agent.log.1", "2026-12-23T12:00:00Z rotated\n");
        let limits = ReadLimits {
            max_dir_entries: 1,
            ..ReadLimits::default()
        };
        let error = read_debug_logs_with_order(
            &root,
            None,
            &limits,
            ordered_names(&["filler-a", "filler-b", "agent.log.1"]),
        )
        .expect_err("direct active probe confirms genuine absence");
        assert!(matches!(error, DebugLogReadError::Root { .. }));
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn file_budget_cannot_turn_a_present_active_into_missing_active() {
        let root = temp_root("zero-file-budget");
        write_named(&root, ACTIVE_LOG_NAME, "2026-12-23T13:00:00Z active\n");
        let limits = ReadLimits {
            max_files: 0,
            ..ReadLimits::default()
        };
        let outcome = read_debug_logs_with_order(
            &root,
            None,
            &limits,
            ordered_names(&["agent.log"]),
        )
        .expect("present active is omitted by budget, not missing");
        assert!(outcome.truncated);
        let text = String::from_utf8(outcome.body).expect("utf-8");
        assert!(text.contains(&format!("{MARKER_PREFIX}FILE_COUNT_OMITTED")), "{text}");
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn symlinks_and_directories_at_log_names_are_refused_not_followed() {
        let root = temp_root("symlink-read");
        write_named(&root, ACTIVE_LOG_NAME, "2026-12-23T10:00:00Z real\n");
        let outside = temp_root("symlink-victim");
        let victim = outside.join("secret.log");
        std::fs::write(&victim, "DO-NOT-READ\n").expect("victim");
        std::os::unix::fs::symlink(&victim, root.join("agent.log.1")).expect("symlink");
        std::fs::create_dir(root.join("agent.log.2")).expect("dir");
        let outcome = read_body(&root, None, &ReadLimits::default());
        let text = String::from_utf8(outcome.body).expect("utf-8");
        assert!(outcome.truncated, "a refusal is visible");
        assert!(
            text.contains(&format!("{MARKER_PREFIX}REFUSED_ENTRY")),
            "{text}"
        );
        assert!(
            !text.contains("DO-NOT-READ"),
            "symlink target content must never be served"
        );
        assert!(text.contains("real"));
        let _ = std::fs::remove_dir_all(root);
        let _ = std::fs::remove_dir_all(outside);
    }

    #[test]
    fn reader_refuses_a_symlink_swap_at_open_and_marks_the_response() {
        let root = temp_root("read-open-symlink-swap");
        let outside = temp_root("read-open-symlink-target");
        let target = outside.join("secret.log");
        std::fs::write(&target, "DO-NOT-READ\n").expect("target");
        write_named(&root, ACTIVE_LOG_NAME, "2026-12-23T10:00:00Z original\n");
        let target_hook = target.clone();
        set_test_hook(move |point, root, name| {
            assert_eq!(point, TestHookPoint::BeforeReadOpen);
            assert_eq!(name, ACTIVE_LOG_NAME);
            swap_with_symlink(root, name, "original.log", &target_hook);
        });

        let outcome = read_body(&root, None, &ReadLimits::default());
        let text = String::from_utf8(outcome.body).expect("utf-8");
        assert!(outcome.truncated);
        assert!(text.contains(&format!("{MARKER_PREFIX}FILE_VANISHED")), "{text}");
        assert!(!text.contains("DO-NOT-READ"), "{text}");
        assert_eq!(
            std::fs::read_to_string(&target).expect("untouched target"),
            "DO-NOT-READ\n"
        );
        let _ = std::fs::remove_dir_all(root);
        let _ = std::fs::remove_dir_all(outside);
    }

    #[test]
    fn reader_detects_a_regular_file_inode_swap_at_open() {
        let root = temp_root("read-open-inode-swap");
        write_named(&root, ACTIVE_LOG_NAME, "2026-12-23T10:00:00Z active\n");
        write_named(&root, "agent.log.1", "2026-12-23T09:00:00Z original\n");
        let directory = LogRoot::open(&root, false).expect("pinned root");
        let candidate = candidate_at(&directory, "agent.log.1", Some(1));
        set_test_hook(move |point, root, name| {
            assert_eq!(point, TestHookPoint::BeforeReadOpen);
            assert_eq!(name, "agent.log.1");
            std::fs::rename(root.join(name), root.join("original.log")).expect("preserve original");
            std::fs::write(root.join(name), "DO-NOT-READ replacement\n").expect("replacement");
        });

        let slice = read_candidate(&directory, &candidate, &ReadLimits::default())
            .expect("identity mismatch is a marked race, not an IO error");
        assert!(slice.is_none(), "a different regular inode must not be read");
        assert_eq!(
            std::fs::read_to_string(root.join("agent.log.1")).expect("replacement"),
            "DO-NOT-READ replacement\n"
        );
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn reader_reads_the_pinned_inode_when_the_name_swaps_after_open() {
        let root = temp_root("read-after-open-swap");
        let outside = temp_root("read-after-open-target");
        let target = outside.join("secret.log");
        std::fs::write(&target, "DO-NOT-READ\n").expect("target");
        write_named(&root, ACTIVE_LOG_NAME, "2026-12-23T10:00:00Z active\n");
        write_named(&root, "agent.log.1", "2026-12-23T09:00:00Z original\n");
        let directory = LogRoot::open(&root, false).expect("pinned root");
        let candidate = candidate_at(&directory, "agent.log.1", Some(1));
        let target_hook = target.clone();
        set_test_hook(move |point, root, name| {
            assert_eq!(point, TestHookPoint::AfterReadOpen);
            assert_eq!(name, "agent.log.1");
            swap_with_symlink(root, name, "original.log", &target_hook);
        });

        let slice = read_candidate(&directory, &candidate, &ReadLimits::default())
            .expect("opened handle remains valid")
            .expect("original inode is read");
        assert_eq!(slice.bytes, b"2026-12-23T09:00:00Z original\n");
        assert!(!slice.bytes.windows(b"DO-NOT-READ".len()).any(|window| window == b"DO-NOT-READ"));
        let _ = std::fs::remove_dir_all(root);
        let _ = std::fs::remove_dir_all(outside);
    }

    #[test]
    fn vanished_files_are_marked_and_never_break_the_response() {
        // The rotation race at its seam: the file is gone by open time.
        let root = temp_root("race");
        write_named(&root, ACTIVE_LOG_NAME, "2026-12-23T10:00:00Z active\n");
        write_named(&root, "agent.log.1", "2026-12-23T09:00:00Z doomed\n");
        let directory = LogRoot::open(&root, false).expect("pinned root");
        let identity = platform::inspect_at(&directory, "agent.log.1")
            .expect("inspect")
            .expect("present")
            .identity;
        let candidate = Candidate {
            name: "agent.log.1".to_owned(),
            rotated_index: Some(1),
            identity,
        };
        std::fs::remove_file(root.join("agent.log.1")).expect("delete mid-flight");
        let slice = read_candidate(&directory, &candidate, &ReadLimits::default()).expect("no error");
        assert!(slice.is_none(), "a vanished file is the marked race path");
        // And end-to-end: a dangling name (listed match deleted later)
        // still answers successfully with the marker vocabulary.
        write_named(&root, "agent.log.1", "2026-12-23T09:00:00Z fine\n");
        let outcome = read_body(&root, None, &ReadLimits::default());
        assert!(!outcome.truncated, "a stable second read is clean");
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn missing_root_or_active_is_an_explicit_error_never_empty_success() {
        let missing = temp_root("gone").join("runtime");
        let error = read_debug_logs(&missing, None, &ReadLimits::default())
            .expect_err("a root that does not exist must fail explicitly");
        assert!(matches!(error, DebugLogReadError::Root { .. }));

        let root = temp_root("no-active");
        write_named(&root, "agent.log.1", "stale rotated only\n");
        let error = read_debug_logs(&root, None, &ReadLimits::default())
            .expect_err("rotated files without an active anchor must fail");
        assert!(matches!(error, DebugLogReadError::Root { .. }));
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn unreadable_active_file_is_an_explicit_error() {
        // The direct active probe still sees a regular file, but the open
        // fails: that is `DebugLogReadError::Active`, surfaced as an HTTP
        // 500 — never an empty success. (Skipped where the test uid can
        // read any mode, e.g. root.)
        let root = temp_root("unreadable-active");
        let active = root.join(ACTIVE_LOG_NAME);
        write_named(root, ACTIVE_LOG_NAME, "2026-12-23T10:00:00Z active\n");
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&active, std::fs::Permissions::from_mode(0o000))
            .expect("chmod 000");
        if std::fs::File::open(&active).is_ok() {
            // Running as a uid that ignores mode bits: nothing to assert.
            let _ = std::fs::set_permissions(&active, std::fs::Permissions::from_mode(0o600));
            let _ = std::fs::remove_dir_all(root);
            return;
        }
        let error = read_debug_logs(&root, None, &ReadLimits::default())
            .expect_err("an unopenable active file must fail explicitly");
        assert!(
            matches!(error, DebugLogReadError::Active { .. }),
            "got {error:?}"
        );
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn swapped_directory_at_rotated_name_is_refused_and_marked() {
        // A directory planted at a rotated name (including a swap after a
        // prior valid listing) is refused by no-follow inspection/open,
        // marked, and never read through.
        let root = temp_root("swapped-rotated");
        write_named(&root, ACTIVE_LOG_NAME, "2026-12-23T10:00:00Z active\n");
        write_named(&root, "agent.log.1", "2026-12-23T09:00:00Z rotated\n");
        let path = root.join("agent.log.1");
        std::fs::remove_file(&path).expect("remove");
        std::fs::create_dir(&path).expect("dir at rotated name");
        let outcome = read_debug_logs(&root, None, &ReadLimits::default())
            .expect("the swap is a refusal, not a failure");
        assert!(outcome.truncated);
        let text = String::from_utf8(outcome.body).expect("utf-8");
        assert!(
            text.contains(&format!("{MARKER_PREFIX}REFUSED_ENTRY"))
                || text.contains(&format!("{MARKER_PREFIX}FILE_VANISHED")),
            "the swap must be visible: {text}"
        );
        assert!(text.contains("active"));
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn cursor_over_files_filters_per_record_and_never_shifts_order() {
        let root = temp_root("cursor");
        write_named(
            &root,
            ACTIVE_LOG_NAME,
            "2026-12-23T12:00:00Z active-old\n2026-12-23T13:00:00Z active-new\n",
        );
        write_named(
            &root,
            "agent.log.1",
            "2026-12-23T11:00:01Z rotated-kept\n2026-12-23T10:00:00Z rotated-dropped\n",
        );
        let outcome = read_body(&root, Some("2026-12-23T11:00:00Z"), &ReadLimits::default());
        let text = String::from_utf8(outcome.body).expect("utf-8");
        assert!(!text.contains("rotated-dropped"), "{text}");
        assert!(
            text.contains("rotated-kept"),
            "one second past the exclusive cursor keeps it: {text}"
        );
        assert!(text.contains("active-old"));
        assert!(text.contains("active-new"));
        assert!(
            text.find("rotated-kept").unwrap() < text.find("active-new").unwrap(),
            "order preserved: {text}"
        );
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn retention_full_with_a_pre_retention_cursor_is_marked() {
        let root = temp_root("retention");
        write_named(&root, ACTIVE_LOG_NAME, "2026-12-23T15:00:00Z active\n");
        for index in 1..=DEFAULT_MAX_ROTATED_FILES {
            write_named(
                &root,
                &format!("agent.log.{index}"),
                &format!("2026-12-23T{:02}:00:00Z rotated-{index}\n", 14 - index),
            );
        }
        let outcome = read_body(&root, Some("2020-01-01T00:00:00Z"), &ReadLimits::default());
        let text = String::from_utf8(outcome.body).expect("utf-8");
        assert!(outcome.truncated);
        assert!(
            text.contains(&format!("{MARKER_PREFIX}RETENTION_OMITTED")),
            "a cursor older than all retained data is marked: {text}"
        );
        // A cursor inside the retained window is honest without the flag:
        // every generation was read, older records excluded by the cursor
        // are visibility, not omission.
        let outcome = read_body(&root, Some("2026-12-23T14:30:00Z"), &ReadLimits::default());
        let text = String::from_utf8(outcome.body).expect("utf-8");
        assert!(!outcome.truncated, "{text}");
        assert!(text.contains("active"));
        assert!(!text.contains("rotated-1"), "older than the cursor: {text}");
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn malformed_lines_survive_a_cursorless_read_verbatim() {
        let root = temp_root("malformed");
        write_named(
            &root,
            ACTIVE_LOG_NAME,
            "2026-12-23T10:00:00Z INFO start\n  backtrace frame one\n  backtrace frame two\n2026-12-23T10:00:01Z INFO end\n",
        );
        let outcome = read_body(&root, None, &ReadLimits::default());
        let text = String::from_utf8(outcome.body).expect("utf-8");
        assert!(text.contains("backtrace frame one"));
        assert!(text.contains("backtrace frame two"));
        assert!(!outcome.truncated, "no cursor means nothing is dropped");
        let _ = std::fs::remove_dir_all(root);
    }
}
