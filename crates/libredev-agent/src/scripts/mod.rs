//! Script runner: start/stop/cron execution with dependency ordering,
//! timeouts, the timed-out-vs-pipes-left-open distinction, dual file+shipper
//! logging, timing reports, and a durable once-per-build startup marker
//! (spec 07 "Scripts" and the reconnect-safety departures).

pub mod shell;

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use chrono::Utc;
use libredev_agent_api::{
    LogLevel, ScriptDependencyRequirement, ScriptSpec, ScriptStage, ScriptStatus, ScriptTiming,
    ScriptTimingsRequest,
};
use tokio::io::{AsyncBufReadExt, AsyncRead, BufReader};
use tokio::time::{Duration, timeout};

use crate::api::AgentApi;
use crate::logs::{LogSender, LogsWriter};

/// Grace period for stdout/stderr to drain after the child exits; a process
/// that exits 0 but keeps the pipes open past this maps to `pipes_left_open`.
const WAIT_DELAY: Duration = Duration::from_secs(10);
/// Budget for the detached timing report.
const TIMING_BUDGET: Duration = Duration::from_secs(30);

/// Outcome of one script run.
#[derive(Debug, Clone)]
pub struct ScriptOutcome {
    pub status: ScriptStatus,
    pub exit_code: Option<i32>,
    /// Combined stdout and stderr, capped at 10 KiB.
    pub output: String,
    /// Whether combined output exceeded the capture limit.
    pub output_truncated: bool,
}

impl ScriptOutcome {
    /// Whether this outcome must fail the surrounding lifecycle phase.
    #[must_use]
    pub fn is_failure(&self) -> bool {
        matches!(
            self.status,
            ScriptStatus::ExitFailure
                | ScriptStatus::TimedOut
                | ScriptStatus::PipesLeftOpen
                | ScriptStatus::Canceled
        )
    }
}

#[derive(Default)]
struct OutputCapture {
    value: String,
    truncated: bool,
}

impl OutputCapture {
    const LIMIT_BYTES: usize = 10 << 10;

    fn push_line(&mut self, line: &str) {
        let line_bytes = line.len().saturating_add(1);
        if self.value.len().saturating_add(line_bytes) > Self::LIMIT_BYTES {
            let remaining = Self::LIMIT_BYTES.saturating_sub(self.value.len());
            let mut boundary = remaining.min(line.len());
            while !line.is_char_boundary(boundary) {
                boundary -= 1;
            }
            self.value.push_str(&line[..boundary]);
            self.truncated = true;
            return;
        }
        self.value.push_str(line);
        self.value.push('\n');
    }

    fn snapshot(&self) -> (String, bool) {
        (
            self.value
                .strip_suffix('\n')
                .unwrap_or(&self.value)
                .to_owned(),
            self.truncated,
        )
    }
}

fn boxed_read(
    pipe: Option<impl AsyncRead + Send + Unpin + 'static>,
) -> Box<dyn AsyncRead + Send + Unpin> {
    match pipe {
        Some(p) => Box::new(p),
        None => Box::new(tokio::io::empty()),
    }
}

fn open_writer(
    sender: &Arc<LogSender>,
    source_id: &str,
    level: LogLevel,
    path: &Path,
) -> LogsWriter {
    let plain = LogsWriter::new(sender.clone(), source_id.to_owned(), level);
    let (writer, err) = plain.with_log_file(path);
    if let Some(e) = err {
        tracing::warn!(path = %path.display(), error = %e, "script log file unavailable, shipping only");
    }
    writer
}

/// Executes manifest scripts against a log source and the timing endpoint.
pub struct ScriptRunner {
    api: Arc<dyn AgentApi>,
    sender: Arc<LogSender>,
    log_dir: PathBuf,
    script_data_dir: PathBuf,
    script_bin_dir: PathBuf,
    shell: PathBuf,
}

impl ScriptRunner {
    #[must_use]
    pub fn new(
        api: Arc<dyn AgentApi>,
        sender: Arc<LogSender>,
        log_dir: PathBuf,
        script_data_dir: PathBuf,
    ) -> Self {
        // Supervisors pass `<state-dir>/script-data`. Keep the binary directory
        // beside it at `<state-dir>/script-bin`, matching the command PATH.
        let script_bin_dir = script_data_dir.parent().map_or_else(
            || script_data_dir.join("bin"),
            crate::config::script_bin_dir,
        );
        Self {
            api,
            sender,
            log_dir,
            script_data_dir,
            script_bin_dir,
            shell: shell::resolve_shell(),
        }
    }

    #[must_use]
    pub fn api(&self) -> &Arc<dyn AgentApi> {
        &self.api
    }

    /// Binary directory exported to this runner's scripts.
    #[must_use]
    pub fn script_bin_dir(&self) -> &Path {
        &self.script_bin_dir
    }

    /// Run one script to completion, log its output, report a timing
    /// (detached, best-effort), and return the outcome.
    pub async fn run(
        &self,
        spec: &ScriptSpec,
        stage: ScriptStage,
        cwd: &Path,
        extra_env: &HashMap<String, String>,
    ) -> ScriptOutcome {
        let start = Utc::now();
        let outcome = self.run_inner(spec, cwd, extra_env).await;
        let end = Utc::now();
        Self::report_timing_detached(
            &self.api,
            ScriptTiming {
                script_id: spec.id.clone(),
                stage,
                status: outcome.status,
                exit_code: outcome.exit_code,
                start,
                end,
            },
        );
        outcome
    }

    /// Report a timing on a detached 30s budget, best-effort.
    pub fn report_timing_detached(api: &Arc<dyn AgentApi>, timing: ScriptTiming) {
        let api = api.clone();
        tokio::spawn(async move {
            let req = ScriptTimingsRequest {
                timings: vec![timing],
            };
            let _ = timeout(TIMING_BUDGET, api.script_timings(req)).await;
        });
    }

    fn default_log_path(&self, spec: &ScriptSpec) -> PathBuf {
        if spec.log_path.is_empty() {
            self.log_dir
                .join(format!("libredev-script-{}.log", spec.log_source_id))
        } else {
            shell::expand_home(&spec.log_path)
        }
    }

    #[allow(clippy::too_many_lines)] // spawn/collect/timeout for one script is one straight line of execution
    async fn run_inner(
        &self,
        spec: &ScriptSpec,
        cwd: &Path,
        extra_env: &HashMap<String, String>,
    ) -> ScriptOutcome {
        let log_path = self.default_log_path(spec);
        let data_dir = self.script_data_dir.join(&spec.log_source_id);
        if shell::ensure_dir(&data_dir).is_err() {
            tracing::warn!(script = %spec.display_name, "could not create script data dir");
        }
        if shell::ensure_dir(&self.script_bin_dir).is_err() {
            tracing::warn!(script = %spec.display_name, "could not create script bin dir");
        }
        let out_writer = Arc::new(open_writer(
            &self.sender,
            &spec.log_source_id,
            LogLevel::Info,
            &log_path,
        ));
        let err_writer = Arc::new(open_writer(
            &self.sender,
            &spec.log_source_id,
            LogLevel::Error,
            &log_path,
        ));

        let mut cmd = std::process::Command::new(&self.shell);
        cmd.arg("-c")
            .arg(&spec.script)
            .current_dir(cwd)
            .envs(extra_env)
            .env("LIBREDEV_SCRIPT_DATA_DIR", &data_dir)
            .env("LIBREDEV_SCRIPT_BIN_DIR", &self.script_bin_dir)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());
        #[cfg(unix)]
        {
            // Own process group so a timeout kills the whole tree.
            std::os::unix::process::CommandExt::process_group(&mut cmd, 0);
        }

        let mut child = match tokio::process::Command::from(cmd).spawn() {
            Ok(child) => child,
            Err(e) => {
                err_writer.emit(&format!(
                    "could not start script {}: {e}",
                    spec.display_name
                ));
                return ScriptOutcome {
                    status: ScriptStatus::ExitFailure,
                    exit_code: None,
                    output: String::new(),
                    output_truncated: false,
                };
            }
        };

        let capture = Arc::new(Mutex::new(OutputCapture::default()));
        let out_task = {
            let w = Arc::clone(&out_writer);
            let capture = Arc::clone(&capture);
            let reader = BufReader::new(boxed_read(child.stdout.take()));
            tokio::spawn(async move {
                let mut lines = reader.lines();
                while let Ok(Some(line)) = lines.next_line().await {
                    capture
                        .lock()
                        .expect("script output lock poisoned")
                        .push_line(&line);
                    w.emit(&line);
                }
            })
        };
        let err_task = {
            let w = Arc::clone(&err_writer);
            let capture = Arc::clone(&capture);
            let reader = BufReader::new(boxed_read(child.stderr.take()));
            tokio::spawn(async move {
                let mut lines = reader.lines();
                while let Ok(Some(line)) = lines.next_line().await {
                    capture
                        .lock()
                        .expect("script output lock poisoned")
                        .push_line(&line);
                    w.emit(&line);
                }
            })
        };

        let limit = if spec.timeout_ms <= 0 {
            Duration::from_secs(u64::MAX / 4)
        } else {
            Duration::from_millis(u64::try_from(spec.timeout_ms).unwrap_or(0))
        };

        let exit = match timeout(limit, child.wait()).await {
            Err(_elapsed) => {
                if let Some(pid) = child.id() {
                    kill_tree(pid);
                }
                let _ = timeout(Duration::from_secs(5), child.wait()).await;
                let (output, output_truncated) = capture
                    .lock()
                    .expect("script output lock poisoned")
                    .snapshot();
                return ScriptOutcome {
                    status: ScriptStatus::TimedOut,
                    exit_code: None,
                    output,
                    output_truncated,
                };
            }
            Ok(Ok(status)) => status,
            Ok(Err(e)) => {
                err_writer.emit(&format!("script {} failed: {e}", spec.display_name));
                return ScriptOutcome {
                    status: ScriptStatus::ExitFailure,
                    exit_code: None,
                    output: String::new(),
                    output_truncated: false,
                };
            }
        };

        // Pipes must drain within the wait delay after the child exits; this
        // is what distinguishes "timed out" from "exited 0 but kept stdout
        // open".
        if timeout(WAIT_DELAY, join_pipes(out_task, err_task))
            .await
            .is_err()
        {
            err_writer.emit(
                "the script exited successfully but left its stdout or stderr open; \
                 output may be truncated",
            );
            let (output, output_truncated) = capture
                .lock()
                .expect("script output lock poisoned")
                .snapshot();
            return ScriptOutcome {
                status: ScriptStatus::PipesLeftOpen,
                exit_code: exit.code(),
                output,
                output_truncated,
            };
        }
        let (output, output_truncated) = capture
            .lock()
            .expect("script output lock poisoned")
            .snapshot();
        ScriptOutcome {
            status: if exit.success() {
                ScriptStatus::Ok
            } else {
                ScriptStatus::ExitFailure
            },
            exit_code: exit.code(),
            output,
            output_truncated,
        }
    }
}

async fn join_pipes(out: tokio::task::JoinHandle<()>, err: tokio::task::JoinHandle<()>) {
    let _ = tokio::join!(out, err);
}

#[cfg(unix)]
fn kill_tree(pid: u32) {
    // Negative pid targets the child's process group (set via
    // `process_group(0)` at spawn).
    #![allow(unsafe_code, reason = "FFI: killpg on the spawned process group")]
    unsafe {
        libc::killpg(pid as libc::pid_t, libc::SIGKILL);
    }
}

#[cfg(not(unix))]
fn kill_tree(_pid: u32) {}

// ---------------------------------------------------------------------------
// Once-per-build startup marker (durable; survives process restarts).
// ---------------------------------------------------------------------------

/// `<state_dir>/startup/<build-id>.completed`
#[must_use]
pub fn startup_marker_path(state_dir: &Path, build_id: &str) -> PathBuf {
    state_dir
        .join("startup")
        .join(format!("{build_id}.completed"))
}

/// Whether a complete start-script marker exists for this build. Empty or
/// partially written files left by a crash are not completion markers.
#[must_use]
pub fn startup_marker_present(state_dir: &Path, build_id: &str) -> bool {
    let Ok(raw) = std::fs::read_to_string(startup_marker_path(state_dir, build_id)) else {
        return false;
    };
    raw.strip_prefix("completed_at=")
        .and_then(|value| value.trim().parse::<chrono::DateTime<Utc>>().ok())
        .is_some()
}

/// Durably record that start scripts completed for this build. The complete
/// temporary file is synced before an atomic rename publishes the marker.
///
/// # Errors
///
/// I/O errors writing, syncing, or publishing the marker.
pub fn mark_startup_completed(state_dir: &Path, build_id: &str) -> std::io::Result<()> {
    use std::io::Write;

    if startup_marker_present(state_dir, build_id) {
        return Ok(());
    }
    let path = startup_marker_path(state_dir, build_id);
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let tmp = path.with_extension(format!("completed.{}.tmp", uuid::Uuid::new_v4()));
    let result = (|| {
        let mut file = std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&tmp)?;
        writeln!(file, "completed_at={}", Utc::now().to_rfc3339())?;
        file.sync_all()?;
        std::fs::rename(&tmp, &path)?;
        sync_parent(&path)
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
        if startup_marker_present(state_dir, build_id) {
            return Ok(());
        }
    }
    result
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

// ---------------------------------------------------------------------------
// Dependency ordering.
// ---------------------------------------------------------------------------

/// Topologically order start scripts so prerequisites come first. Scripts that
/// also have a cron schedule run at startup when `run_on_start` is set. Scripts
/// in a cycle or behind a missing prerequisite fall back to manifest order.
#[must_use]
pub fn order_start_scripts(scripts: &[ScriptSpec]) -> Vec<ScriptSpec> {
    order_by_dependencies(
        scripts
            .iter()
            .filter(|script| script.run_on_start)
            .cloned()
            .collect(),
    )
}

/// Topologically order stop scripts with the same prerequisite direction as
/// start scripts, so prerequisite outcomes gate their dependents.
#[must_use]
pub fn order_stop_scripts(scripts: &[ScriptSpec]) -> Vec<ScriptSpec> {
    order_by_dependencies(
        scripts
            .iter()
            .filter(|script| script.run_on_stop)
            .cloned()
            .collect(),
    )
}

/// Scripts with cron schedules, in manifest order. Each schedule runs
/// independently after the ready transition.
#[must_use]
pub fn cron_scripts(scripts: &[ScriptSpec]) -> Vec<ScriptSpec> {
    scripts
        .iter()
        .filter(|script| !script.cron.is_empty())
        .cloned()
        .collect()
}

fn order_by_dependencies(mut remaining: Vec<ScriptSpec>) -> Vec<ScriptSpec> {
    let mut ordered = Vec::with_capacity(remaining.len());
    let mut done: Vec<String> = Vec::new();
    while !remaining.is_empty() {
        let before = remaining.len();
        remaining.retain(|spec| {
            let ready = spec
                .dependencies
                .iter()
                .all(|d| done.iter().any(|address| address == &d.resource_address));
            if ready {
                done.push(spec.resource_address.clone());
                ordered.push(spec.clone());
            }
            !ready
        });
        if remaining.len() == before {
            ordered.append(&mut remaining);
        }
    }
    ordered
}

/// Whether `spec` must be skipped given the recorded outcomes of its
/// prerequisites (exit code per resource address; missing means never ran).
#[must_use]
#[allow(clippy::implicit_hasher)] // outcomes maps are built inline with the default hasher
pub fn prerequisite_unmet(spec: &ScriptSpec, outcomes: &HashMap<String, Option<i32>>) -> bool {
    spec.dependencies.iter().any(|d| {
        match (outcomes.get(&d.resource_address).copied(), d.requirement) {
            (None, _) => true,
            (Some(_), ScriptDependencyRequirement::Completion) => false,
            (Some(code), ScriptDependencyRequirement::Success) => !matches!(code, Some(0)),
        }
    })
}

/// Normalize an outcome into the prerequisite bookkeeping map value.
#[must_use]
pub fn record_outcome(outcome: &ScriptOutcome) -> Option<i32> {
    match outcome.status {
        ScriptStatus::Ok => Some(0),
        ScriptStatus::Skipped | ScriptStatus::Canceled => None,
        _ => Some(outcome.exit_code.filter(|code| *code != 0).unwrap_or(1)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::MockApi;
    use std::sync::atomic::Ordering;

    fn runner() -> (ScriptRunner, Arc<MockApi>) {
        let dir =
            std::env::temp_dir().join(format!("libredev-agent-scripts-{}", uuid::Uuid::new_v4()));
        let api = Arc::new(MockApi::default());
        let sender = Arc::new(LogSender::new(
            api.clone(),
            libredev_agent_api::LogLimits::default(),
            dir.join("spool"),
            1 << 20,
        ));
        let r = ScriptRunner::new(api.clone(), sender, dir.join("logs"), dir.join("data"));
        (r, api)
    }

    fn spec(script: &str, timeout_ms: i64) -> ScriptSpec {
        ScriptSpec {
            id: uuid::Uuid::new_v4().to_string(),
            log_source_id: "src".to_owned(),
            script: script.to_owned(),
            display_name: "test".to_owned(),
            timeout_ms,
            run_on_start: true,
            ..ScriptSpec::default()
        }
    }

    #[tokio::test]
    async fn exit_status_mapping() {
        let (r, api) = runner();
        let ok = r
            .run(
                &spec("echo hello", 5_000),
                ScriptStage::Start,
                Path::new("/tmp"),
                &HashMap::new(),
            )
            .await;
        assert_eq!(ok.status, ScriptStatus::Ok);
        assert_eq!(ok.exit_code, Some(0));

        let fail = r
            .run(
                &spec("exit 3", 5_000),
                ScriptStage::Start,
                Path::new("/tmp"),
                &HashMap::new(),
            )
            .await;
        assert_eq!(fail.status, ScriptStatus::ExitFailure);
        assert_eq!(fail.exit_code, Some(3));

        // Timing reports reach the API (detached, give it a moment).
        for _ in 0..50 {
            if api.timing_count.load(Ordering::SeqCst) >= 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(api.timing_count.load(Ordering::SeqCst) >= 2);
    }

    #[tokio::test]
    async fn timeout_kills_and_maps_status() {
        let (r, _api) = runner();
        let start = std::time::Instant::now();
        let out = r
            .run(
                &spec("sleep 30", 300),
                ScriptStage::Start,
                Path::new("/tmp"),
                &HashMap::new(),
            )
            .await;
        assert_eq!(out.status, ScriptStatus::TimedOut);
        assert!(
            start.elapsed() < Duration::from_secs(10),
            "timeout must bound the run"
        );
    }

    #[test]
    fn dependency_ordering_and_skip_rules() {
        let a = ScriptSpec {
            resource_address: "libredev_script.a".to_owned(),
            ..spec("exit 1", 1_000)
        };
        let b = ScriptSpec {
            resource_address: "libredev_script.b".to_owned(),
            dependencies: vec![libredev_agent_api::ScriptDependency {
                resource_address: "libredev_script.a".to_owned(),
                requirement: ScriptDependencyRequirement::Success,
            }],
            ..spec("echo b", 1_000)
        };
        let ordered = order_start_scripts(&[b.clone(), a.clone()]);
        assert_eq!(
            ordered
                .iter()
                .map(|s| s.resource_address.as_str())
                .collect::<Vec<_>>(),
            vec!["libredev_script.a", "libredev_script.b"],
            "prerequisites run first"
        );

        let mut outcomes = HashMap::new();
        outcomes.insert("libredev_script.a".to_owned(), Some(1));
        assert!(
            prerequisite_unmet(&b, &outcomes),
            "success requirement unmet"
        );
        outcomes.insert("libredev_script.a".to_owned(), Some(0));
        assert!(!prerequisite_unmet(&b, &outcomes));
        outcomes.insert("libredev_script.a".to_owned(), None);
        assert!(
            prerequisite_unmet(&b, &outcomes),
            "never ran is unmet for success"
        );

        let b_completion = ScriptSpec {
            dependencies: vec![libredev_agent_api::ScriptDependency {
                resource_address: "libredev_script.a".to_owned(),
                requirement: ScriptDependencyRequirement::Completion,
            }],
            ..b.clone()
        };
        outcomes.insert("libredev_script.a".to_owned(), Some(1));
        assert!(
            !prerequisite_unmet(&b_completion, &outcomes),
            "completion only requires the prerequisite to have run"
        );
    }
}
