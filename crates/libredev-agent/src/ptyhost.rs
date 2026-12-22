//! Reconnecting pseudo-terminal sessions.
//!
//! A session belongs to the client-supplied UUID, not to a socket. Output is
//! retained in a bounded byte ring while no client is attached, so a new
//! attachment can replay the tail before live bytes resume.

use std::{
    collections::{BTreeMap, HashMap, VecDeque},
    io::{Read, Write},
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use chrono::Utc;
use libredev_agent_api::{ConnectionEvent, TerminalInit};
use portable_pty::{Child, ChildKiller, CommandBuilder, MasterPty, PtySize, native_pty_system};
use tokio::{sync::mpsc, task::JoinHandle};
use uuid::Uuid;

pub const DEFAULT_RETENTION: Duration = Duration::from_mins(5);
pub const DEFAULT_ATTACH_TIMEOUT: Duration = Duration::from_secs(30);
pub const DEFAULT_RING_BYTES: usize = 1024 * 1024;
const MAX_DIMENSION: u16 = 1000;
const EVENT_QUEUE: usize = 256;
const COMMAND_QUEUE: usize = 256;

/// A command installed by template configuration. Client input selects only
/// the map key; it never supplies the program, arguments, or shell text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TrustedCommand {
    Executable { program: String, args: Vec<String> },
    Shell(String),
}

impl TrustedCommand {
    #[must_use]
    pub fn executable(program: impl Into<String>, args: Vec<String>) -> Self {
        Self::Executable {
            program: program.into(),
            args,
        }
    }

    #[must_use]
    pub fn shell(command: impl Into<String>) -> Self {
        Self::Shell(command.into())
    }
}

/// Local policy and resource limits for a terminal host.
#[derive(Clone, Debug)]
pub struct PtyHostConfig {
    pub login_shell: String,
    pub allowed_shells: Vec<String>,
    pub apps: BTreeMap<String, TrustedCommand>,
    pub environment: BTreeMap<String, String>,
    pub working_directory: Option<PathBuf>,
    pub retention: Duration,
    pub attach_timeout: Duration,
    pub ring_bytes: usize,
}

impl Default for PtyHostConfig {
    fn default() -> Self {
        let login_shell = std::env::var("SHELL").unwrap_or_else(|_| "/bin/sh".to_owned());
        Self {
            allowed_shells: vec![login_shell.clone()],
            login_shell,
            apps: BTreeMap::new(),
            environment: BTreeMap::new(),
            working_directory: None,
            retention: DEFAULT_RETENTION,
            attach_timeout: DEFAULT_ATTACH_TIMEOUT,
            ring_bytes: DEFAULT_RING_BYTES,
        }
    }
}

/// Destination for connection audit events. The hook is synchronous and must
/// not perform network I/O; the runtime's reporter batches these events.
pub type ConnectionEventHook = Arc<dyn Fn(ConnectionEvent) + Send + Sync + 'static>;

/// Errors produced while resolving or attaching a terminal.
#[derive(Debug, thiserror::Error)]
pub enum PtyError {
    #[error("terminal dimensions must be between 1 and {MAX_DIMENSION}")]
    InvalidDimension,
    #[error("terminal shell is not allowed")]
    ShellNotAllowed,
    #[error("terminal app is not allowed")]
    AppNotAllowed,
    #[error("terminal attach timed out")]
    AttachTimeout,
    #[error("terminal host is draining")]
    Draining,
    #[error("terminal session is unavailable")]
    SessionUnavailable,
    #[error("terminal process failed: {0}")]
    Spawn(String),
    #[error("terminal stream is closed")]
    Closed,
    #[error("terminal user name is invalid")]
    InvalidUser,
    #[error("container_user switch unavailable: the agent is not running as uid 0 (LDC21)")]
    UserSwitchUnavailable,
    #[error("terminal user does not exist in the container passwd database")]
    UserUnknown,
}

/// Output and lifecycle events received by an attachment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PtyEvent {
    Output(Vec<u8>),
    Exit { code: Option<i32> },
}

#[derive(Clone, Debug)]
enum Command {
    Input(Vec<u8>),
    Resize { cols: u16, rows: u16 },
}

#[derive(Clone, Debug)]
struct Envelope {
    attachment: u64,
    command: Command,
}

/// One attached client stream. Dropping it detaches the client but leaves the
/// process and its replay buffer alive for the retention window.
pub struct PtyStream {
    host: PtyHost,
    session: Uuid,
    attachment: u64,
    events: mpsc::Receiver<PtyEvent>,
    commands: mpsc::Sender<Envelope>,
}

impl std::fmt::Debug for PtyStream {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("PtyStream")
            .field("session", &self.session)
            .field("attachment", &self.attachment)
            .finish_non_exhaustive()
    }
}

impl PtyStream {
    #[must_use]
    pub const fn session(&self) -> Uuid {
        self.session
    }

    /// Receive the next output or exit event.
    pub async fn recv(&mut self) -> Option<PtyEvent> {
        self.events.recv().await
    }

    /// Write raw bytes to the PTY.
    ///
    /// # Errors
    ///
    /// Returns [`PtyError::Closed`] when the session supervisor has exited.
    pub async fn write(&self, bytes: &[u8]) -> Result<(), PtyError> {
        self.send(Command::Input(bytes.to_vec())).await
    }

    /// Resize the kernel PTY.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid dimensions or a closed session.
    pub async fn resize(&self, cols: u16, rows: u16) -> Result<(), PtyError> {
        validate_dimensions(cols, rows)?;
        self.send(Command::Resize { cols, rows }).await
    }

    async fn send(&self, command: Command) -> Result<(), PtyError> {
        self.commands
            .send(Envelope {
                attachment: self.attachment,
                command,
            })
            .await
            .map_err(|_| PtyError::Closed)
    }
}

impl Drop for PtyStream {
    fn drop(&mut self) {
        self.host.detach(self.session, self.attachment);
    }
}

struct Attachment {
    id: u64,
    events: mpsc::Sender<PtyEvent>,
}

#[derive(Clone, Copy)]
enum ExitState {
    Running,
    Exited(Option<i32>),
}

struct SessionState {
    attachment: Option<Attachment>,
    ring: VecDeque<u8>,
    exit: ExitState,
    detached_at: Option<Instant>,
    closing: bool,
}

struct Session {
    id: Uuid,
    ring_bytes: usize,
    state: Mutex<SessionState>,
    commands: mpsc::Sender<Envelope>,
    writer: Arc<Mutex<Option<Box<dyn Write + Send>>>>,
    master: Arc<Mutex<Option<Box<dyn MasterPty + Send>>>>,
    child: Arc<Mutex<Option<Box<dyn Child + Send>>>>,
    killer: Arc<Mutex<Option<Box<dyn ChildKiller + Send + Sync>>>>,
    supervisor: Mutex<Option<JoinHandle<()>>>,
    close_notify: tokio::sync::Notify,
}

fn read_output(mut reader: Box<dyn Read + Send>, output: &mpsc::Sender<Vec<u8>>) {
    let mut buffer = [0_u8; 8192];
    loop {
        match reader.read(&mut buffer) {
            Ok(0) => break,
            Ok(count) => {
                if output.blocking_send(buffer[..count].to_vec()).is_err() {
                    break;
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => break,
        }
    }
}

impl Session {
    fn attach(self: &Arc<Self>, host: &PtyHost, attachment: u64) -> Result<PtyStream, PtyError> {
        let (events_tx, events_rx) = mpsc::channel(EVENT_QUEUE);
        {
            let mut state = self.state.lock().expect("pty state lock poisoned");
            if state.closing {
                return Err(PtyError::Draining);
            }
            state.detached_at = None;
            let replay = state.ring.iter().copied().collect::<Vec<_>>();
            if !replay.is_empty() && events_tx.try_send(PtyEvent::Output(replay)).is_err() {
                return Err(PtyError::SessionUnavailable);
            }
            if let ExitState::Exited(code) = state.exit
                && events_tx.try_send(PtyEvent::Exit { code }).is_err()
            {
                return Err(PtyError::SessionUnavailable);
            }
            state.attachment = Some(Attachment {
                id: attachment,
                events: events_tx,
            });
        }
        Ok(PtyStream {
            host: host.clone(),
            session: self.id,
            attachment,
            events: events_rx,
            commands: self.commands.clone(),
        })
    }

    fn publish_output(&self, bytes: Vec<u8>) {
        let mut state = self.state.lock().expect("pty state lock poisoned");
        if state.closing {
            return;
        }
        append_ring(&mut state.ring, self.ring_bytes, &bytes);
        if let Some(attachment) = state.attachment.as_ref() {
            if attachment.events.try_send(PtyEvent::Output(bytes)).is_err() {
                // A slow client loses its live attachment, not the process or
                // the bounded replay history. A reconnect receives the tail.
                state.attachment = None;
                state.detached_at = Some(Instant::now());
            }
        }
    }

    fn finish(&self, code: Option<i32>) {
        let mut state = self.state.lock().expect("pty state lock poisoned");
        if matches!(state.exit, ExitState::Exited(_)) {
            return;
        }
        state.exit = ExitState::Exited(code);
        if state.attachment.is_none() {
            state.detached_at = Some(Instant::now());
        }
        if let Some(attachment) = state.attachment.as_ref() {
            if attachment.events.try_send(PtyEvent::Exit { code }).is_err() {
                state.attachment = None;
                state.detached_at = Some(Instant::now());
            }
        }
    }

    fn is_current(&self, attachment: u64) -> bool {
        self.state
            .lock()
            .expect("pty state lock poisoned")
            .attachment
            .as_ref()
            .is_some_and(|current| current.id == attachment)
    }

    fn is_closing(&self) -> bool {
        self.state.lock().expect("pty state lock poisoned").closing
    }

    fn close(&self) {
        {
            let mut state = self.state.lock().expect("pty state lock poisoned");
            if state.closing {
                return;
            }
            state.closing = true;
            state.detached_at = Some(Instant::now());
        }
        self.close_notify.notify_waiters();
        if let Ok(mut killer) = self.killer.try_lock()
            && let Some(killer) = killer.as_mut()
        {
            let _ = killer.kill();
        }
        if let Ok(mut writer) = self.writer.try_lock() {
            *writer = None;
        }
    }

    async fn supervise(
        self: Arc<Self>,
        mut commands: mpsc::Receiver<Envelope>,
        reader: Box<dyn Read + Send>,
    ) {
        let (output_tx, mut output_rx) = mpsc::channel::<Vec<u8>>(EVENT_QUEUE);
        let (exit_tx, mut exit_rx) = mpsc::channel::<Option<i32>>(1);
        let reader_task = tokio::task::spawn_blocking(move || read_output(reader, &output_tx));
        let child = self.child.clone();
        let child_task = tokio::task::spawn_blocking(move || {
            let code = {
                let mut guard = child.lock().expect("pty child lock poisoned");
                guard.as_mut().and_then(|child| {
                    child
                        .wait()
                        .ok()
                        .map(|status| status.exit_code().cast_signed())
                })
            };
            let _ = exit_tx.blocking_send(code);
        });

        let mut reader_done = false;
        let mut exit_received = false;
        let mut exit_code = None;
        loop {
            if self.is_closing() {
                break;
            }
            if reader_done && exit_received {
                break;
            }
            tokio::select! {
                command = commands.recv() => {
                    let Some(envelope) = command else { continue; };
                    if !self.is_current(envelope.attachment) {
                        continue;
                    }
                    match envelope.command {
                        Command::Input(bytes) => {
                            let writer = self.writer.clone();
                            let result = tokio::task::spawn_blocking(move || {
                                let mut guard = writer.lock().expect("pty writer lock poisoned");
                                let Some(writer) = guard.as_mut() else { return Ok(()); };
                                writer.write_all(&bytes)?;
                                writer.flush()
                            }).await;
                            if !matches!(result, Ok(Ok(()))) {
                                break;
                            }
                        }
                        Command::Resize { cols, rows } => {
                            let master = self.master.clone();
                            let result = tokio::task::spawn_blocking(move || {
                                let guard = master.lock().expect("pty master lock poisoned");
                                if let Some(master) = guard.as_ref() {
                                    master.resize(PtySize {
                                        rows,
                                        cols,
                                        pixel_width: 0,
                                        pixel_height: 0,
                                    })
                                } else {
                                    Ok(())
                                }
                            }).await;
                            if !matches!(result, Ok(Ok(()))) {
                                break;
                            }
                        }
                    }
                }
                output = output_rx.recv() => {
                    match output {
                        Some(bytes) => self.publish_output(bytes),
                        None => reader_done = true,
                    }
                }
                code = exit_rx.recv() => {
                    match code {
                        Some(code) => {
                            exit_code = code;
                            exit_received = true;
                        }
                        None => {
                            exit_received = true;
                        }
                    }
                }
                () = self.close_notify.notified() => break,
            }
        }
        self.finish(exit_code);
        if !reader_done {
            reader_task.abort();
        }
        if !exit_received {
            child_task.abort();
        }
        let _ = reader_task.await;
        let _ = child_task.await;
    }
}

struct HostInner {
    config: PtyHostConfig,
    sessions: Mutex<HashMap<Uuid, Arc<Session>>>,
    creation: tokio::sync::Mutex<()>,
    draining: AtomicBool,
    reaper_started: AtomicBool,
    next_attachment: AtomicU64,
    event_hook: Mutex<Option<ConnectionEventHook>>,
}

/// Cloneable terminal session manager.
#[derive(Clone)]
pub struct PtyHost {
    inner: Arc<HostInner>,
}

impl std::fmt::Debug for PtyHost {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("PtyHost")
            .field("sessions", &self.session_count())
            .field("draining", &self.inner.draining.load(Ordering::Relaxed))
            .finish()
    }
}

impl Default for PtyHost {
    fn default() -> Self {
        Self::new()
    }
}

impl PtyHost {
    #[must_use]
    pub fn new() -> Self {
        Self::with_config(PtyHostConfig::default())
    }

    #[must_use]
    pub fn with_config(config: PtyHostConfig) -> Self {
        Self {
            inner: Arc::new(HostInner {
                config,
                sessions: Mutex::new(HashMap::new()),
                creation: tokio::sync::Mutex::new(()),
                draining: AtomicBool::new(false),
                reaper_started: AtomicBool::new(false),
                next_attachment: AtomicU64::new(1),
                event_hook: Mutex::new(None),
            }),
        }
    }

    /// Install the connection-event destination used for attach notifications.
    pub fn set_connection_event_hook(&self, hook: Option<ConnectionEventHook>) {
        *self
            .inner
            .event_hook
            .lock()
            .expect("pty event hook lock poisoned") = hook;
    }

    #[must_use]
    pub fn session_count(&self) -> usize {
        self.inner
            .sessions
            .lock()
            .expect("pty sessions lock poisoned")
            .len()
    }

    /// Attach to a new or existing session. A newer attachment replaces the
    /// older live attachment for the same UUID.
    ///
    /// # Errors
    ///
    /// Returns policy, validation, timeout, or process creation errors.
    pub async fn attach(&self, init: TerminalInit) -> Result<PtyStream, PtyError> {
        validate_dimensions(init.cols, init.rows)?;
        if self.inner.draining.load(Ordering::Acquire) {
            return Err(PtyError::Draining);
        }
        self.start_reaper();
        let _creation = self.inner.creation.lock().await;
        if let Some(session) = self
            .inner
            .sessions
            .lock()
            .expect("pty sessions lock poisoned")
            .get(&init.session)
            .cloned()
        {
            let stream = session.attach(self, self.next_attachment())?;
            self.report_connection(&init, "connect", 101);
            return Ok(stream);
        }

        let command = resolve_command(&self.inner.config, &init)?;
        let user_switch = plan_user_switch(init.user.as_deref())?;
        let cancelled = Arc::new(AtomicBool::new(false));
        let create_cancelled = cancelled.clone();
        let create_config = self.inner.config.clone();
        let create_init = init.clone();
        let create = tokio::task::spawn_blocking(move || {
            create_running(
                &create_config,
                &create_init,
                command,
                user_switch,
                &create_cancelled,
            )
        });
        let running = match tokio::time::timeout(self.inner.config.attach_timeout, create).await {
            Ok(Ok(Ok(running))) => running,
            Ok(Ok(Err(error))) => return Err(error),
            Ok(Err(error)) => return Err(PtyError::Spawn(error.to_string())),
            Err(_) => {
                cancelled.store(true, Ordering::Release);
                return Err(PtyError::AttachTimeout);
            }
        };

        let killer = Some(running.child.clone_killer());
        let (commands, command_rx) = mpsc::channel(COMMAND_QUEUE);
        let session = Arc::new(Session {
            id: init.session,
            ring_bytes: self.inner.config.ring_bytes.max(4096),
            state: Mutex::new(SessionState {
                attachment: None,
                ring: VecDeque::new(),
                exit: ExitState::Running,
                detached_at: None,
                closing: false,
            }),
            commands,
            writer: Arc::new(Mutex::new(Some(running.writer))),
            master: Arc::new(Mutex::new(Some(running.master))),
            child: Arc::new(Mutex::new(Some(running.child))),
            killer: Arc::new(Mutex::new(killer)),
            supervisor: Mutex::new(None),
            close_notify: tokio::sync::Notify::new(),
        });
        self.inner
            .sessions
            .lock()
            .expect("pty sessions lock poisoned")
            .insert(init.session, session.clone());
        let stream = session.attach(self, self.next_attachment())?;
        let supervisor_session = session.clone();
        let handle = tokio::spawn(async move {
            supervisor_session
                .supervise(command_rx, running.reader)
                .await;
        });
        *session
            .supervisor
            .lock()
            .expect("pty supervisor lock poisoned") = Some(handle);
        self.report_connection(&init, "connect", 101);
        Ok(stream)
    }

    /// Stop accepting attachments, close live processes, and wait for their
    /// supervisors within the supplied deadline.
    pub async fn drain(&self, deadline: Duration) {
        self.inner.draining.store(true, Ordering::Release);
        let sessions = {
            let mut map = self
                .inner
                .sessions
                .lock()
                .expect("pty sessions lock poisoned");
            map.drain().map(|(_, session)| session).collect::<Vec<_>>()
        };
        let mut tasks = tokio::task::JoinSet::new();
        for session in sessions {
            session.close();
            if let Some(handle) = session
                .supervisor
                .lock()
                .expect("pty supervisor lock poisoned")
                .take()
            {
                tasks.spawn(async move {
                    let _ = handle.await;
                });
            }
        }
        let wait = async { while tasks.join_next().await.is_some() {} };
        if tokio::time::timeout(deadline, wait).await.is_err() {
            tasks.abort_all();
        }
    }

    fn next_attachment(&self) -> u64 {
        self.inner.next_attachment.fetch_add(1, Ordering::Relaxed)
    }

    fn detach(&self, session: Uuid, attachment: u64) {
        let Some(session) = self
            .inner
            .sessions
            .lock()
            .expect("pty sessions lock poisoned")
            .get(&session)
            .cloned()
        else {
            return;
        };
        let mut state = session.state.lock().expect("pty state lock poisoned");
        if state
            .attachment
            .as_ref()
            .is_some_and(|current| current.id == attachment)
        {
            state.attachment = None;
            state.detached_at = Some(Instant::now());
        }
    }

    fn report_connection(&self, init: &TerminalInit, action: &str, status: u16) {
        let hook = self
            .inner
            .event_hook
            .lock()
            .expect("pty event hook lock poisoned")
            .clone();
        if let Some(hook) = hook {
            hook(ConnectionEvent {
                id: Uuid::now_v7().to_string(),
                action: action.to_owned(),
                method: "terminal".to_owned(),
                app_name: init.app.clone().unwrap_or_default(),
                ip: String::new(),
                status_code: status,
                reason: init.user.clone(),
                client_session_id: init.session.to_string(),
                rx_bytes: None,
                tx_bytes: None,
                timestamp: Utc::now(),
            });
        }
    }

    fn start_reaper(&self) {
        if self.inner.reaper_started.swap(true, Ordering::AcqRel) {
            return;
        }
        let weak = Arc::downgrade(&self.inner);
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(1)).await;
                let Some(inner) = weak.upgrade() else {
                    break;
                };
                let host = PtyHost { inner };
                host.reap_expired();
            }
        });
    }

    fn reap_expired(&self) {
        let retention = self.inner.config.retention;
        let expired = {
            let map = self
                .inner
                .sessions
                .lock()
                .expect("pty sessions lock poisoned");
            map.values()
                .filter(|session| {
                    let state = session.state.lock().expect("pty state lock poisoned");
                    state.attachment.is_none()
                        && state
                            .detached_at
                            .is_some_and(|detached| detached.elapsed() >= retention)
                })
                .map(|session| (session.id, session.clone()))
                .collect::<Vec<_>>()
        };
        for (id, session) in expired {
            session.close();
            self.inner
                .sessions
                .lock()
                .expect("pty sessions lock poisoned")
                .remove(&id);
            if let Some(handle) = session
                .supervisor
                .lock()
                .expect("pty supervisor lock poisoned")
                .take()
            {
                handle.abort();
            }
        }
    }
}

struct RunningPty {
    master: Box<dyn MasterPty + Send>,
    writer: Box<dyn Write + Send>,
    reader: Box<dyn Read + Send>,
    child: Box<dyn Child + Send>,
}

#[derive(Clone)]
struct ResolvedCommand {
    program: String,
    args: Vec<String>,
}

fn resolve_command(
    config: &PtyHostConfig,
    init: &TerminalInit,
) -> Result<ResolvedCommand, PtyError> {
    if init.app.is_some() && init.shell.is_some() {
        return Err(PtyError::ShellNotAllowed);
    }
    if let Some(slug) = init.app.as_deref() {
        validate_selector(slug)?;
        let command = config.apps.get(slug).ok_or(PtyError::AppNotAllowed)?;
        return Ok(match command {
            TrustedCommand::Executable { program, args } => ResolvedCommand {
                program: program.clone(),
                args: args.clone(),
            },
            TrustedCommand::Shell(command) => ResolvedCommand {
                program: config.login_shell.clone(),
                args: vec!["-lc".to_owned(), command.clone()],
            },
        });
    }
    let shell = init.shell.as_deref().unwrap_or(&config.login_shell);
    validate_selector(shell)?;
    if !config.allowed_shells.iter().any(|allowed| allowed == shell) {
        return Err(PtyError::ShellNotAllowed);
    }
    Ok(ResolvedCommand {
        program: shell.to_owned(),
        args: vec!["-l".to_owned()],
    })
}

fn validate_selector(value: &str) -> Result<(), PtyError> {
    if value.is_empty()
        || value.len() > 256
        || value.contains('\0')
        || value.chars().any(char::is_whitespace)
    {
        return Err(PtyError::ShellNotAllowed);
    }
    Ok(())
}

const fn validate_dimensions(cols: u16, rows: u16) -> Result<(), PtyError> {
    if cols == 0 || rows == 0 || cols > MAX_DIMENSION || rows > MAX_DIMENSION {
        Err(PtyError::InvalidDimension)
    } else {
        Ok(())
    }
}

/// Hidden subcommand that applies a resolved uid/gid and execs the terminal
/// program (spec 38 section 10: setuid re-exec, because the PTY library offers
/// no pre-spawn identity hook).
pub const SETUID_EXEC_FLAG: &str = "__setuid-exec";

/// A pattern-validated `container_user` request, resolved to a numeric
/// identity only later, inside the creation task.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UserSwitch {
    /// The requested user name.
    pub name: String,
}

/// A passwd database entry sufficient to run a login program.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PasswdEntry {
    pub uid: u32,
    pub gid: u32,
    pub home: String,
}

/// Everything the `__setuid-exec` mode needs; produced by
/// [`setuid_reexec_command`] and consumed by [`parse_setuid_exec_args`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SetuidExecRequest {
    pub user: String,
    pub uid: u32,
    pub gid: u32,
    pub home: String,
    pub program: String,
    pub args: Vec<String>,
}

/// Spec 38 section 10 user names: `[a-z0-9._-]{1,32}`, never leading `-`
/// (argv safety). Anything else is refused before any privilege question.
#[must_use]
pub fn is_valid_user_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 32
        && !name.starts_with('-')
        && name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | '-'))
}

/// Whether this process may drop privileges at all: uid 0 only, otherwise
/// the server has already promised `LDC21` (spec 38 section 10/16).
#[cfg(unix)]
#[allow(
    unsafe_code,
    reason = "geteuid is an infallible process-global libc read"
)]
#[must_use]
pub fn running_as_root() -> bool {
    #[cfg(unix)]
    {
        // SAFETY: geteuid is infallible and process-global.
        unsafe { libc::geteuid() == 0 }
    }
    #[cfg(not(unix))]
    {
        false
    }
}

/// Synchronous attach-time decision for `init.user`: absent is no switch;
/// invalid names fail before the privilege question so the error is stable
/// regardless of how the agent runs.
pub fn plan_user_switch(user: Option<&str>) -> Result<Option<UserSwitch>, PtyError> {
    let Some(name) = user else {
        return Ok(None);
    };
    if !is_valid_user_name(name) {
        return Err(PtyError::InvalidUser);
    }
    if !running_as_root() {
        return Err(PtyError::UserSwitchUnavailable);
    }
    Ok(Some(UserSwitch {
        name: name.to_owned(),
    }))
}

/// Resolve a user name against the container's passwd database.
#[cfg(unix)]
#[allow(unsafe_code, reason = "getpwnam_r needs a raw libc passwd lookup")]
pub fn resolve_passwd(name: &str) -> Option<PasswdEntry> {
    let c_name = std::ffi::CString::new(name).ok()?;
    let mut entry: libc::passwd = unsafe { std::mem::zeroed() };
    let mut buffer = vec![0u8; 4096];
    let mut result: *mut libc::passwd = std::ptr::null_mut();
    // SAFETY: getpwnam_r writes only through the provided storage; the
    // pointers all live for the duration of the call.
    let rc = unsafe {
        libc::getpwnam_r(
            c_name.as_ptr(),
            &raw mut entry,
            buffer.as_mut_ptr().cast(),
            buffer.len(),
            &raw mut result,
        )
    };
    if rc != 0 || result.is_null() {
        return None;
    }
    let home = unsafe { (*result).pw_dir.as_ref() }
        .and_then(|ptr| unsafe { std::ffi::CStr::from_ptr(ptr) }.to_str().ok())
        .map(str::to_owned)?;
    Some(PasswdEntry {
        uid: unsafe { (*result).pw_uid },
        gid: unsafe { (*result).pw_gid },
        home,
    })
}

#[cfg(not(unix))]
pub fn resolve_passwd(_name: &str) -> Option<PasswdEntry> {
    None
}

/// Build the re-exec command line for a user switch (spec 38 section 10).
fn setuid_reexec_command(
    switch: &UserSwitch,
    command: ResolvedCommand,
) -> Result<(String, Vec<String>), PtyError> {
    let entry = resolve_passwd(&switch.name).ok_or(PtyError::UserUnknown)?;
    let exe = std::env::current_exe().map_err(|error| {
        PtyError::Spawn(format!("resolve agent binary for user switch: {error}"))
    })?;
    let request = SetuidExecRequest {
        user: switch.name.clone(),
        uid: entry.uid,
        gid: entry.gid,
        home: entry.home,
        program: command.program,
        args: command.args,
    };
    Ok((exe.display().to_string(), setuid_reexec_args(&request)))
}

/// The argv (after the program name) for `__setuid-exec` mode.
#[must_use]
pub fn setuid_reexec_args(request: &SetuidExecRequest) -> Vec<String> {
    let mut argv = vec![
        SETUID_EXEC_FLAG.to_owned(),
        "--user".to_owned(),
        request.user.clone(),
        "--uid".to_owned(),
        request.uid.to_string(),
        "--gid".to_owned(),
        request.gid.to_string(),
        "--home".to_owned(),
        request.home.clone(),
        "--".to_owned(),
    ];
    argv.push(request.program.clone());
    argv.extend(request.args.iter().cloned());
    argv
}

/// Parse `__setuid-exec` argv (starting at the flag). Errors are plain
/// strings because this mode runs before any tracing setup.
///
/// # Errors
///
/// Describes the malformed argument.
pub fn parse_setuid_exec_args<I: Iterator<Item = String>>(
    mut args: I,
) -> Result<SetuidExecRequest, String> {
    match args.next() {
        Some(flag) if flag == SETUID_EXEC_FLAG => {}
        _ => return Err(format!("expected {SETUID_EXEC_FLAG} as the first argument")),
    }
    let mut user: Option<String> = None;
    let mut uid: Option<u32> = None;
    let mut gid: Option<u32> = None;
    let mut home: Option<String> = None;
    loop {
        match args
            .next()
            .ok_or("missing -- separator in __setuid-exec argv")?
        {
            arg if arg == "--" => break,
            arg if arg == "--user" => {
                user = Some(args.next().ok_or("--user requires a value")?);
            }
            arg if arg == "--uid" => {
                let raw = args.next().ok_or("--uid requires a value")?;
                uid = Some(
                    raw.parse()
                        .map_err(|_| format!("--uid is not numeric: {raw}"))?,
                );
            }
            arg if arg == "--gid" => {
                let raw = args.next().ok_or("--gid requires a value")?;
                gid = Some(
                    raw.parse()
                        .map_err(|_| format!("--gid is not numeric: {raw}"))?,
                );
            }
            arg if arg == "--home" => {
                home = Some(args.next().ok_or("--home requires a value")?);
            }
            other => return Err(format!("unexpected {SETUID_EXEC_FLAG} argument: {other}")),
        }
    }
    let program = args.next().ok_or("missing program after --")?;
    Ok(SetuidExecRequest {
        user: user.ok_or("--user is required")?,
        uid: uid.ok_or("--uid is required")?,
        gid: gid.ok_or("--gid is required")?,
        home: home.ok_or("--home is required")?,
        program,
        args: args.collect(),
    })
}

fn create_running(
    config: &PtyHostConfig,
    init: &TerminalInit,
    command: ResolvedCommand,
    user_switch: Option<UserSwitch>,
    cancelled: &AtomicBool,
) -> Result<RunningPty, PtyError> {
    if cancelled.load(Ordering::Acquire) {
        return Err(PtyError::AttachTimeout);
    }
    let (program, args) = match user_switch {
        None => (command.program, command.args),
        Some(switch) => setuid_reexec_command(&switch, command)?,
    };
    let mut builder = CommandBuilder::new(program);
    builder.args(args);
    if let Some(directory) = &config.working_directory {
        builder.cwd(directory);
    }
    for (key, value) in &config.environment {
        builder.env(key, value);
    }
    builder.env("TERM", "xterm-256color");
    let locale = std::env::var("LC_CTYPE")
        .ok()
        .filter(|value| is_utf8(value))
        .unwrap_or_else(|| "C.UTF-8".to_owned());
    builder.env("LC_CTYPE", locale);
    if !std::env::var("LANG").is_ok_and(|value| is_utf8(&value)) {
        builder.env("LANG", "C.UTF-8");
    }
    let pair = native_pty_system()
        .openpty(PtySize {
            rows: init.rows,
            cols: init.cols,
            pixel_width: 0,
            pixel_height: 0,
        })
        .map_err(|error| PtyError::Spawn(error.to_string()))?;
    let mut child = pair
        .slave
        .spawn_command(builder)
        .map_err(|error| PtyError::Spawn(error.to_string()))?;
    if cancelled.load(Ordering::Acquire) {
        let _ = child.kill();
        return Err(PtyError::AttachTimeout);
    }
    drop(pair.slave);
    let reader = pair
        .master
        .try_clone_reader()
        .map_err(|error| PtyError::Spawn(error.to_string()))?;
    let writer = pair
        .master
        .take_writer()
        .map_err(|error| PtyError::Spawn(error.to_string()))?;
    Ok(RunningPty {
        master: pair.master,
        writer,
        reader,
        child,
    })
}

fn is_utf8(value: &str) -> bool {
    let normalized = value.to_ascii_lowercase().replace(['-', '_'], "");
    normalized.contains("utf8")
}

fn append_ring(ring: &mut VecDeque<u8>, capacity: usize, bytes: &[u8]) {
    if bytes.len() >= capacity {
        ring.clear();
        ring.extend(bytes[bytes.len() - capacity..].iter().copied());
        return;
    }
    ring.extend(bytes.iter().copied());
    while ring.len() > capacity {
        ring.pop_front();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn echo_host() -> PtyHost {
        let mut config = PtyHostConfig {
            login_shell: "/bin/sh".to_owned(),
            allowed_shells: vec!["/bin/sh".to_owned()],
            ..Default::default()
        };
        config.apps.insert(
            "echo".to_owned(),
            TrustedCommand::executable("/bin/echo", vec!["hello-from-pty".to_owned()]),
        );
        config.attach_timeout = Duration::from_secs(5);
        PtyHost::with_config(config)
    }

    async fn next_output(stream: &mut PtyStream) -> Vec<u8> {
        let mut output = Vec::new();
        for _ in 0..20 {
            match tokio::time::timeout(Duration::from_secs(5), stream.recv())
                .await
                .expect("PTY output timeout")
            {
                Some(PtyEvent::Output(bytes)) => {
                    output.extend(bytes);
                    if output
                        .windows(b"hello-from-pty".len())
                        .any(|w| w == b"hello-from-pty")
                    {
                        return output;
                    }
                }
                Some(PtyEvent::Exit { .. }) | None => break,
            }
        }
        output
    }

    #[tokio::test]
    async fn spawns_echo_and_replays_after_detach() {
        let host = echo_host();
        let session = Uuid::new_v4();
        let init = TerminalInit {
            app: Some("echo".to_owned()),
            ..TerminalInit::new(session, 80, 24)
        };
        let mut first = host.attach(init.clone()).await.expect("attach echo");
        let first_output = next_output(&mut first).await;
        assert!(
            first_output
                .windows(b"hello-from-pty".len())
                .any(|w| w == b"hello-from-pty")
        );
        drop(first);
        let mut second = host.attach(init).await.expect("reattach echo");
        let replay = next_output(&mut second).await;
        assert!(
            replay
                .windows(b"hello-from-pty".len())
                .any(|w| w == b"hello-from-pty")
        );
        host.drain(Duration::from_secs(5)).await;
    }

    #[tokio::test]
    async fn reports_exit_and_rejects_untrusted_shell() {
        let host = echo_host();
        let session = Uuid::new_v4();
        let mut stream = host
            .attach(TerminalInit {
                app: Some("echo".to_owned()),
                ..TerminalInit::new(session, 80, 24)
            })
            .await
            .expect("attach echo");
        let mut exited = false;
        for _ in 0..20 {
            match tokio::time::timeout(Duration::from_secs(5), stream.recv())
                .await
                .expect("exit timeout")
            {
                Some(PtyEvent::Exit { code }) => {
                    assert_eq!(code, Some(0));
                    exited = true;
                    break;
                }
                Some(PtyEvent::Output(_)) => {}
                None => break,
            }
        }
        assert!(exited);
        let error = host
            .attach(TerminalInit {
                shell: Some("/bin/sh -c 'echo no'".to_owned()),
                ..TerminalInit::new(Uuid::new_v4(), 80, 24)
            })
            .await
            .expect_err("arbitrary shell must be rejected");
        assert!(matches!(error, PtyError::ShellNotAllowed));
        host.drain(Duration::from_secs(5)).await;
    }

    #[tokio::test]
    async fn connection_hook_observes_attach() {
        let host = echo_host();
        let count = Arc::new(AtomicUsize::new(0));
        let hook_count = count.clone();
        host.set_connection_event_hook(Some(Arc::new(move |event| {
            assert_eq!(event.method, "terminal");
            hook_count.fetch_add(1, Ordering::SeqCst);
        })));
        let stream = host
            .attach(TerminalInit {
                app: Some("echo".to_owned()),
                ..TerminalInit::new(Uuid::new_v4(), 80, 24)
            })
            .await
            .expect("attach echo");
        assert_eq!(count.load(Ordering::SeqCst), 1);
        drop(stream);
        host.drain(Duration::from_secs(5)).await;
    }

    #[test]
    fn user_name_pattern_gates_invalid_names() {
        assert!(is_valid_user_name("node"));
        assert!(is_valid_user_name("dev-user.1_x"));
        assert!(is_valid_user_name("a".repeat(32).as_str()));
        assert!(!is_valid_user_name(""));
        assert!(!is_valid_user_name("-x"));
        assert!(!is_valid_user_name("User"));
        assert!(!is_valid_user_name("bad name"));
        assert!(!is_valid_user_name("bad;name"));
        assert!(!is_valid_user_name(&"a".repeat(33)));
    }

    #[test]
    fn plan_user_switch_validates_before_the_privilege_question() {
        assert!(plan_user_switch(None).unwrap().is_none());
        assert!(matches!(
            plan_user_switch(Some("bad name")),
            Err(PtyError::InvalidUser)
        ));
        let outcome = plan_user_switch(Some("node"));
        if running_as_root() {
            assert_eq!(
                outcome.unwrap(),
                Some(UserSwitch {
                    name: "node".to_owned()
                })
            );
        } else {
            assert!(matches!(outcome, Err(PtyError::UserSwitchUnavailable)));
        }
    }

    #[test]
    fn setuid_reexec_argv_roundtrips() {
        let request = SetuidExecRequest {
            user: "node".to_owned(),
            uid: 1000,
            gid: 1001,
            home: "/home/node".to_owned(),
            program: "/bin/sh".to_owned(),
            args: vec!["-l".to_owned()],
        };
        let parsed = parse_setuid_exec_args(setuid_reexec_args(&request).into_iter())
            .expect("built argv must parse back");
        assert_eq!(parsed, request);
    }

    #[test]
    fn setuid_parser_rejects_malformed_argv() {
        fn to_owned(items: &[&str]) -> std::vec::IntoIter<String> {
            items
                .iter()
                .map(|s| (*s).to_owned())
                .collect::<Vec<_>>()
                .into_iter()
        }
        assert!(parse_setuid_exec_args(to_owned(&["--user", "x"])).is_err());
        assert!(
            parse_setuid_exec_args(to_owned(&[SETUID_EXEC_FLAG, "--uid", "x", "--", "sh"]))
                .is_err()
        );
        assert!(
            parse_setuid_exec_args(to_owned(&[
                SETUID_EXEC_FLAG,
                "--user",
                "n",
                "--uid",
                "1",
                "--gid",
                "2",
                "--home",
                "/"
            ]))
            .is_err()
        );
    }

    #[cfg(unix)]
    #[test]
    fn passwd_resolution_matches_the_database() {
        let root = resolve_passwd("root").expect("root exists on unix");
        assert_eq!(root.uid, 0);
        assert_ne!(root.home, "");
        assert!(resolve_passwd("no-such-user-zz9").is_none());
    }
}
