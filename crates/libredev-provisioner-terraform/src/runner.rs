//! Subprocess lifecycle for OpenTofu/Terraform (spec 20 section 5.2).
//!
//! Every invocation runs with `current_dir(job_dir)` (no `-chdir`), streams
//! output line-by-line to a [`LogSink`] with sensitive values redacted, and
//! reacts to cancellation with SIGINT followed by SIGKILL after
//! [`CANCEL_GRACE`].

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use libredev_proto::provisioner::v1 as pb;
use tokio::io::AsyncBufReadExt as _;
use tokio::io::BufReader;
use tokio::process::Command;
use tokio::sync::mpsc;

use crate::error::{Error, Result};

pub use tokio_util::sync::CancellationToken as CancelToken;

/// Plan artifact written by `plan -out` and consumed by `apply` and by the
/// saved-plan graph via an explicit `graph -plan=` argument.
pub const PLAN_FILENAME: &str = "terraform.tfplan";
/// Local state file name kept in the job directory.
pub const STATE_FILENAME: &str = "terraform.tfstate";
/// Grace period between SIGINT and SIGKILL when cancelling.
pub const CANCEL_GRACE: Duration = Duration::from_secs(10);
/// Wall-clock budget for a single hung command (5 min fail per spec 20).
pub const HUNG_JOB_TIMEOUT: Duration = Duration::from_secs(300);
/// Marker replacing sensitive values in streamed logs.
pub const REDACTED: &str = "[redacted]";

/// Provisioner log line sink from the checkpointed session contract.
pub type LogSink = mpsc::Sender<pb::Log>;

/// Collected result of one command run.
#[derive(Clone)]
pub struct RunOutput {
    /// Full raw stdout (unredacted; needed for `show -json`).
    pub stdout: String,
    /// Full raw stderr.
    pub stderr: String,
    /// Exit code when the process exited normally.
    pub code: Option<i32>,
}

/// Per-invocation runner options.
#[derive(Clone)]
pub struct RunOpts {
    /// Full argument vector after the binary path.
    pub args: Vec<String>,
    /// Complete child environment (caller builds it with [`crate::env`]).
    pub env: Vec<(String, String)>,
    /// Values redacted from streamed log lines and returned errors.
    pub secrets: Vec<String>,
    /// Stream stdout as log events. Raw stdout is always returned in
    /// [`RunOutput`], including when this is false.
    pub log_stdout: bool,
    /// Non-zero exit codes that still count as success (plan: 2).
    pub allowed_exit_codes: Vec<i32>,
    /// Wall-clock timeout; defaults to [`HUNG_JOB_TIMEOUT`].
    pub timeout: Option<Duration>,
    /// Stage name used in logs and error messages.
    pub stage: String,
}

impl Default for RunOpts {
    fn default() -> Self {
        Self {
            args: Vec::new(),
            env: Vec::new(),
            secrets: Vec::new(),
            log_stdout: true,
            allowed_exit_codes: Vec::new(),
            timeout: None,
            stage: String::from("terraform"),
        }
    }
}

impl std::fmt::Debug for RunOutput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RunOutput")
            .field("stdout_bytes", &self.stdout.len())
            .field("stderr_bytes", &self.stderr.len())
            .field("code", &self.code)
            .finish()
    }
}

impl std::fmt::Debug for RunOpts {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RunOpts")
            .field("args_len", &self.args.len())
            .field("env_len", &self.env.len())
            .field("secrets_len", &self.secrets.len())
            .field("log_stdout", &self.log_stdout)
            .field("allowed_exit_codes", &self.allowed_exit_codes)
            .field("timeout", &self.timeout)
            .field("stage", &self.stage)
            .finish()
    }
}

/// Runs CLI invocations against one resolved binary.
#[derive(Debug, Clone)]
pub struct Runner {
    /// Resolved binary path.
    pub binary: PathBuf,
}

impl Runner {
    /// New runner for a resolved binary.
    #[must_use]
    pub fn new(binary: impl Into<PathBuf>) -> Self {
        Self {
            binary: binary.into(),
        }
    }

    /// Run `args` in `job_dir`, streaming redacted logs and honouring
    /// cancellation and the hung-job timeout.
    ///
    /// # Errors
    ///
    /// Returns an error when the process cannot be spawned, its output stream
    /// closes, it is cancelled, it times out, or it exits with a disallowed code.
    #[allow(clippy::too_many_lines)]
    pub async fn run(
        &self,
        job_dir: &Path,
        opts: &RunOpts,
        log: Option<&LogSink>,
        cancel: &CancelToken,
    ) -> Result<RunOutput> {
        if cancel.is_cancelled() {
            return Err(Error::Cancelled {
                cmd: opts.stage.clone(),
            });
        }
        let mut cmd = Command::new(&self.binary);
        cmd.current_dir(job_dir)
            .args(&opts.args)
            .env_clear()
            .envs(opts.env.iter().cloned())
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        let mut child = cmd.spawn()?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| Error::Config("stdout pipe closed".to_string()))?;
        let stderr = child
            .stderr
            .take()
            .ok_or_else(|| Error::Config("stderr pipe closed".to_string()))?;

        let (tx, mut rx) = mpsc::unbounded_channel::<(bool, String)>();
        tokio::spawn(pump_lines(stdout, false, tx.clone()));
        tokio::spawn(pump_lines(stderr, true, tx));

        let mut stdout_buf = String::new();
        let mut stderr_buf = String::new();
        let mut code: Option<i32> = None;
        let mut rx_done = false;
        let timeout_duration = opts.timeout.unwrap_or(HUNG_JOB_TIMEOUT);
        let timeout = tokio::time::sleep(timeout_duration);
        tokio::pin!(timeout);

        loop {
            tokio::select! {
                biased;
                () = cancel.cancelled(), if code.is_none() => {
                    escalate(&mut child).await;
                    return Err(Error::Cancelled { cmd: opts.stage.clone() });
                }
                () = &mut timeout, if code.is_none() => {
                    let _ = child.start_kill();
                    let _ = child.wait().await;
                    return Err(Error::Timeout {
                        cmd: opts.stage.clone(),
                        secs: timeout_duration.as_secs(),
                    });
                }
                maybe_line = rx.recv(), if !rx_done => {
                    match maybe_line {
                        Some((is_err, line)) => {
                            if is_err {
                                stderr_buf.push_str(&line);
                                stderr_buf.push('\n');
                            } else {
                                stdout_buf.push_str(&line);
                                stdout_buf.push('\n');
                            }
                            if let Some(sink) = log
                                && (is_err || opts.log_stdout)
                            {
                                let event = pb::Log {
                                    source: pb::LogSource::Provisioner as i32,
                                    level: log_level(&line, is_err) as i32,
                                    created_at_ms: chrono::Utc::now().timestamp_millis(),
                                    stage: opts.stage.clone(),
                                    output: redact(&line, &opts.secrets),
                                };
                                sink.send(event).await.map_err(|_| Error::UpdateStreamClosed)?;
                            }
                        }
                        None => rx_done = true,
                    }
                }
                status = child.wait(), if code.is_none() => {
                    code = status.ok().and_then(|s| s.code());
                }
            }
            if rx_done && code.is_some() {
                break;
            }
        }

        while let Ok((is_err, line)) = rx.try_recv() {
            if is_err {
                stderr_buf.push_str(&line);
                stderr_buf.push('\n');
            } else {
                stdout_buf.push_str(&line);
                stdout_buf.push('\n');
            }
        }

        let ok = code == Some(0) || opts.allowed_exit_codes.iter().any(|c| Some(*c) == code);
        if ok {
            return Ok(RunOutput {
                stdout: stdout_buf,
                stderr: stderr_buf,
                code,
            });
        }
        let tail = redact(&stderr_tail(&stderr_buf), &opts.secrets);
        Err(Error::Exit {
            cmd: opts.stage.clone(),
            status: code.map_or_else(|| "signal".to_string(), |c| c.to_string()),
            tail,
        })
    }
}

async fn pump_lines<R>(reader: R, is_err: bool, tx: mpsc::UnboundedSender<(bool, String)>)
where
    R: tokio::io::AsyncRead + Unpin,
{
    let mut lines = BufReader::new(reader).lines();
    while let Ok(Some(line)) = lines.next_line().await {
        if tx.send((is_err, line)).is_err() {
            break;
        }
    }
}

async fn escalate(child: &mut tokio::process::Child) {
    #[cfg(unix)]
    #[allow(unsafe_code)]
    {
        if let Some(pid) = child.id() {
            // SAFETY: pid belongs to our spawned child; SIGINT asks OpenTofu
            // to shut down gracefully.
            unsafe {
                libc::kill(pid.cast_signed(), libc::SIGINT);
            }
        }
        if tokio::time::timeout(CANCEL_GRACE, child.wait())
            .await
            .is_err()
        {
            let _ = child.start_kill();
            let _ = child.wait().await;
        }
    }
    #[cfg(not(unix))]
    {
        let _ = child.start_kill();
        let _ = child.wait().await;
    }
}

/// Map a raw output line to a protocol log level.
#[must_use]
pub fn log_level(line: &str, is_err: bool) -> pb::LogLevel {
    if line.trim_start().starts_with('{')
        && let Ok(v) = serde_json::from_str::<serde_json::Value>(line)
        && let Some(level) = v.get("@level").and_then(serde_json::Value::as_str)
    {
        return match level {
            "trace" => pb::LogLevel::Trace,
            "debug" => pb::LogLevel::Debug,
            "warn" | "warning" => pb::LogLevel::Warn,
            "error" => pb::LogLevel::Error,
            _ => pb::LogLevel::Info,
        };
    }
    if is_err {
        pb::LogLevel::Error
    } else {
        pb::LogLevel::Info
    }
}

/// Replace every occurrence of each non-empty secret in `line`.
#[must_use]
pub fn redact(line: &str, secrets: &[String]) -> String {
    let mut ordered: Vec<&str> = secrets
        .iter()
        .map(String::as_str)
        .filter(|secret| !secret.is_empty())
        .collect();
    ordered.sort_by_key(|secret| std::cmp::Reverse(secret.len()));
    let mut out = line.to_string();
    for secret in ordered {
        out = out.replace(secret, REDACTED);
    }
    out
}

fn stderr_tail(stderr: &str) -> String {
    let chars: Vec<char> = stderr.chars().collect();
    let start = chars.len().saturating_sub(512);
    chars[start..].iter().collect()
}

/// `version -json`.
#[must_use]
pub fn argv_version() -> Vec<String> {
    vec!["version".into(), "-json".into()]
}

/// `init -json -no-color -input=false` for CLIs with structured init support.
#[must_use]
pub fn argv_init() -> Vec<String> {
    argv_init_for(crate::version::CliVersion {
        major: 1,
        minor: 9,
        patch: 0,
    })
}

/// Build init argv, enabling `-json` only for CLI 1.9 and newer.
#[must_use]
pub fn argv_init_for(version: crate::version::CliVersion) -> Vec<String> {
    let mut args = vec!["init".into()];
    if version.at_least(1, 9) {
        args.push("-json".into());
    }
    args.extend(["-no-color".into(), "-input=false".into()]);
    args
}

/// `plan -json -no-color -input=false -refresh=true -out=terraform.tfplan [-var k=v ...]`.
#[must_use]
pub fn argv_plan(vars: &BTreeMap<String, String>) -> Vec<String> {
    argv_plan_for(vars, false)
}

/// Build plan argv, adding `-destroy` when the caller selected a destroy plan.
/// Stop transitions must use a normal apply so templates can retain storage.
#[must_use]
pub fn argv_plan_for(vars: &BTreeMap<String, String>, destroy: bool) -> Vec<String> {
    let mut args = vec![
        "plan".into(),
        "-json".into(),
        "-no-color".into(),
        "-input=false".into(),
        "-refresh=true".into(),
        format!("-out={PLAN_FILENAME}"),
    ];
    if destroy {
        args.push("-destroy".into());
    }
    for (k, v) in vars {
        args.push("-var".into());
        args.push(format!("{k}={v}"));
    }
    args
}

/// `show -json -no-color terraform.tfplan`.
#[must_use]
pub fn argv_show(plan_file: &str) -> Vec<String> {
    vec![
        "show".into(),
        "-json".into(),
        "-no-color".into(),
        plan_file.into(),
    ]
}

/// `show -json -no-color` for the current state.
#[must_use]
pub fn argv_show_state() -> Vec<String> {
    vec!["show".into(), "-json".into(), "-no-color".into()]
}

/// `apply -json -no-color -auto-approve -input=false <planfile>`.
#[must_use]
pub fn argv_apply(plan_file: &str) -> Vec<String> {
    vec![
        "apply".into(),
        "-json".into(),
        "-no-color".into(),
        "-auto-approve".into(),
        "-input=false".into(),
        plan_file.into(),
    ]
}

/// `graph -plan=terraform.tfplan -type=plan` for the saved-plan graph.
/// Setting `-plan` switches the CLI's default graph type to `apply`, so
/// `-type=plan` must be explicit to keep the plan-graph contract.
#[must_use]
pub fn argv_graph_plan() -> Vec<String> {
    vec![
        "graph".into(),
        format!("-plan={PLAN_FILENAME}"),
        "-type=plan".into(),
    ]
}

/// `graph` for the configuration/state-derived graph (`GraphSource::State`).
#[must_use]
pub fn argv_graph_state() -> Vec<String> {
    vec!["graph".into()]
}
