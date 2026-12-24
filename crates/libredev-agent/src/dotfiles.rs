//! CLI dotfiles lifecycle reporter: project the workspace's
//! `.libredev-dotfiles.json` state file through
//! `POST /api/v1/agent/dotfiles-state`.
//!
//! The CLI (`libredev_cli::dotfiles`) is the only writer of that file: it
//! records the outcome of each `libredev dotfiles` run in the workspace
//! home. This loop reads the file — bounded, read-only, never parsing
//! anything else about the repository — and reports it so the control
//! plane can project the lifecycle columns behind `GET /users/me/dotfiles`
//! instead of honestly staying `never`.
//!
//! Honesty rules mirror the listener-port reporter:
//!
//! * absence stays absence. No home, no file, an unparseable file, a file
//!   larger than [`MAX_STATE_FILE_BYTES`], or a `never` status all report
//!   nothing at all; the server keeps whatever newer truth it has, and an
//!   older agent that never runs this code leaves the projection at the
//!   truthful `never`. Nothing here fabricates a run.
//! * only completed runs travel. `status: "never"` is the absence of a
//!   run and is skipped before deserialization (the strict wire enum
//!   refuses it by design, so a `never` file could only ever parse into a
//!   probe, never into a report).
//! * the report carries no identity: the server derives the projected
//!   owner from this agent's credential, so a stale or edited file cannot
//!   point a projection at another user, and the repository/branch binding
//!   there decides whether a report applies at all.
//! * failure degrades quietly: the loop retries on the next tick, and the
//!   server-side ordering (newest-run-wins, `.bak` rows preserved) makes a
//!   retried or late report incapable of moving state backwards.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use libredev_agent_api::DotfilesStateRequest;
use tokio::sync::watch;

use crate::api::AgentApi;

/// File name the CLI writes beside the persistent home
/// (`STATE_FILE_NAME` in `crates/libredev-cli/src/dotfiles.rs`). Duplicated
/// as a literal because the agent deliberately never links the CLI crate.
const STATE_FILE_NAME: &str = ".libredev-dotfiles.json";
/// How often the file is re-read.
const READ_INTERVAL: Duration = Duration::from_secs(15);
/// Quiet reports are resent this often so a server-side row rewrite (for
/// example a restore) converges without waiting for the next CLI run.
const REFRESH_AFTER: Duration = Duration::from_secs(600);
/// Hard cap on the state file size. The CLI writes one small JSON document
/// per run; anything larger is corruption or a planted file, and is
/// skipped whole rather than partially parsed.
const MAX_STATE_FILE_BYTES: u64 = 64 * 1024;

/// Resolve the state file path: the dotfiles home override, else the
/// process home (the workspace user's home inside an agent).
fn state_file_path() -> Option<PathBuf> {
    let home = std::env::var_os("LIBREDEV_DOTFILES_HOME")
        .or_else(|| std::env::var_os("HOME"))
        .map(PathBuf::from)?;
    Some(home.join(STATE_FILE_NAME))
}

/// Read and classify one candidate file. `None` means "report nothing":
/// honest absence, unreadable, oversized, unparseable, `never`, or an
/// unconfigured (`empty()`) state document — none of those is a lifecycle
/// event, and inventing one would falsify the projection.
fn read_state_file(path: &Path) -> Option<DotfilesStateRequest> {
    let metadata = match std::fs::metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return None,
        Err(error) => {
            tracing::debug!(%error, path = %path.display(), "dotfiles state file unreadable; reporting nothing");
            return None;
        }
    };
    if !metadata.is_file() || metadata.len() > MAX_STATE_FILE_BYTES {
        tracing::debug!(
            path = %path.display(),
            size = metadata.len(),
            "dotfiles state file is not a small regular file; reporting nothing"
        );
        return None;
    }
    // Read one byte past the cap: a file whose size metadata lied about
    // still cannot smuggle an unbounded document into the parser.
    let Ok(text) = read_bounded(path) else {
        tracing::debug!(path = %path.display(), "dotfiles state file read failed; reporting nothing");
        return None;
    };
    let Ok(document) = serde_json::from_str::<serde_json::Value>(&text) else {
        tracing::debug!(path = %path.display(), "dotfiles state file is not valid JSON; reporting nothing");
        return None;
    };
    // `never` (and any status outside the completed-run vocabulary) is the
    // absence of a reportable run; the strict wire enum would reject the
    // whole document, so classify the status on the loose document first
    // and keep this skip deliberate rather than an incidental parse error.
    let status = document.get("status").and_then(serde_json::Value::as_str);
    if !matches!(status, Some("success") | Some("failure")) {
        return None;
    }
    // Unconfigured CLI `empty()` documents name no repository: there is no
    // run and nothing to bind a projection to.
    if document
        .get("repository")
        .and_then(serde_json::Value::as_str)
        .is_none_or(str::is_empty)
    {
        return None;
    }
    match serde_json::from_value::<DotfilesStateRequest>(document) {
        Ok(request) => Some(request),
        Err(error) => {
            // A completed-run status with a shape this lane will not
            // invent or coerce: skip whole and leave the server's truth.
            tracing::debug!(%error, path = %path.display(), "dotfiles state file does not match the lifecycle wire shape; reporting nothing");
            None
        }
    }
}

/// Read at most `MAX_STATE_FILE_BYTES + 1` bytes of `path` as UTF-8.
fn read_bounded(path: &Path) -> std::io::Result<String> {
    use std::io::Read as _;
    let mut file = std::fs::File::open(path)?;
    let mut buffer = Vec::with_capacity(MAX_STATE_FILE_BYTES as usize + 1);
    file.by_ref()
        .take(MAX_STATE_FILE_BYTES + 1)
        .read_to_end(&mut buffer)?;
    if buffer.len() as u64 > MAX_STATE_FILE_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "state file exceeds the size cap",
        ));
    }
    String::from_utf8(buffer).map_err(|error| std::io::Error::new(error.utf8_error().kind(), error))
}

/// Reporter state machine: report on first observation and on content
/// change, and refresh quiet snapshots so a server-side reset converges.
#[derive(Debug, Default)]
struct ReportCycle {
    last_reported: Option<DotfilesStateRequest>,
    last_reported_at: Option<tokio::time::Instant>,
}

impl ReportCycle {
    fn needs_report(&self, state: &DotfilesStateRequest, now: tokio::time::Instant) -> bool {
        match (&self.last_reported, self.last_reported_at) {
            (Some(previous), Some(at)) => {
                previous != state || now.duration_since(at) >= REFRESH_AFTER
            }
            _ => true,
        }
    }

    fn record_success(&mut self, state: &DotfilesStateRequest, now: tokio::time::Instant) {
        self.last_reported = Some(state.clone());
        self.last_reported_at = Some(now);
    }

    /// A failed send must make the *next* tick retry even an unchanged file.
    fn record_failure(&mut self) {
        self.last_reported_at = None;
    }
}

/// Read-and-report loop. Ends when `stop` fires (or its sender drops) or
/// no home can be resolved at all. Every transient condition degrades to
/// a debug log: the server reads missing reports as no lifecycle data,
/// never as a fabricated run.
pub async fn run(api: Arc<dyn AgentApi>, mut stop: watch::Receiver<bool>) {
    let Some(path) = state_file_path() else {
        tracing::debug!("no home directory for this agent; dotfiles state stays unreported");
        return;
    };
    let mut cycle = ReportCycle::default();
    let mut ticker = tokio::time::interval(READ_INTERVAL);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            changed = stop.changed() => {
                if changed.is_err() || *stop.borrow_and_update() {
                    return;
                }
            }
            _ = ticker.tick() => {}
        }
        let Some(state) = read_state_file(&path) else {
            continue;
        };
        let now = tokio::time::Instant::now();
        if !cycle.needs_report(&state, now) {
            continue;
        }
        match api.report_dotfiles_state(state.clone()).await {
            Ok(response) => {
                // A refusal is still an acknowledgement: the server kept
                // its newer or differently-bound state, and resending the
                // same document until it changes would be noise.
                if !response.applied {
                    tracing::debug!(
                        reason = ?response.reason,
                        "dotfiles state report acknowledged without applying"
                    );
                }
                cycle.record_success(&state, now);
            }
            Err(error) => {
                tracing::debug!(%error, "dotfiles state report failed; will retry");
                cycle.record_failure();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use libredev_agent_api::DotfilesLifecycleStatus;

    fn write(dir: &Path, contents: &str) -> PathBuf {
        let path = dir.join(STATE_FILE_NAME);
        std::fs::write(&path, contents).expect("write state file");
        path
    }

    fn success_document() -> serde_json::Value {
        serde_json::json!({
            "repository": "https://example.invalid/dotfiles.git",
            "branch": "main",
            "status": "success",
            "last_success_at": "2026-12-23T10:00:00+00:00",
            "last_failure_at": null,
            "last_error": null,
            "conflicts": [{
                "source": "/home/coder/.dotfiles/.vimrc",
                "destination": "/home/coder/.vimrc",
                "backup": "/home/coder/.vimrc.bak"
            }],
            "install_script": "/home/coder/.dotfiles/install.sh",
            "instructions": ["Review the conflict."]
        })
    }

    #[test]
    fn a_completed_run_reports_the_file_field_for_field() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = write(dir.path(), &success_document().to_string());
        let state = read_state_file(&path).expect("success state reports");
        assert_eq!(state.repository, "https://example.invalid/dotfiles.git");
        assert_eq!(state.branch.as_deref(), Some("main"));
        assert_eq!(state.status, DotfilesLifecycleStatus::Success);
        assert!(state.last_success_at.is_some(), "RFC3339 string parses");
        assert_eq!(state.conflicts.len(), 1);
        assert_eq!(state.conflicts[0].backup, "/home/coder/.vimrc.bak");
        assert_eq!(
            state.install_script.as_deref(),
            Some("/home/coder/.dotfiles/install.sh")
        );
        assert_eq!(state.instructions, ["Review the conflict."]);
    }

    #[test]
    fn failure_documents_report_with_their_error_text() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut document = success_document();
        document["status"] = serde_json::json!("failure");
        document["last_success_at"] = serde_json::json!(null);
        document["last_failure_at"] = serde_json::json!("2026-12-23T11:00:00Z");
        document["last_error"] = serde_json::json!("git clone failed (exit 128)");
        let path = write(dir.path(), &document.to_string());
        let state = read_state_file(&path).expect("failure state reports");
        assert_eq!(state.status, DotfilesLifecycleStatus::Failure);
        assert_eq!(
            state.last_error.as_deref(),
            Some("git clone failed (exit 128)")
        );
    }

    #[test]
    fn absence_never_reports() {
        let dir = tempfile::tempdir().expect("tempdir");

        // No file at all (older agents, and agents whose user never ran
        // the dotfiles CLI): honest nothing.
        assert!(read_state_file(&dir.path().join(STATE_FILE_NAME)).is_none());

        // A directory by the file's name is not a state document.
        std::fs::create_dir(dir.path().join(STATE_FILE_NAME)).expect("mkdir");
        assert!(read_state_file(&dir.path().join(STATE_FILE_NAME)).is_none());
        std::fs::remove_dir(dir.path().join(STATE_FILE_NAME)).expect("rmdir");

        // Unparseable or non-object documents are skipped, never coerced.
        for junk in ["", "{", "[]", "\"success\"", "{}"] {
            let path = write(dir.path(), junk);
            assert!(read_state_file(&path).is_none(), "{junk:?} must not report");
        }

        // `never` is the absence of a run — including the CLI's
        // unconfigured `empty()` document — and never a report.
        let mut never = success_document();
        never["status"] = serde_json::json!("never");
        let path = write(dir.path(), &never.to_string());
        assert!(read_state_file(&path).is_none());
        let empty = serde_json::json!({
            "repository": "",
            "branch": null,
            "status": "never",
            "last_success_at": null,
            "last_failure_at": null,
            "last_error": null,
            "conflicts": [],
            "install_script": null,
            "instructions": ["Configure a repository and run `libredev dotfiles <url>`."]
        });
        let path = write(dir.path(), &empty.to_string());
        assert!(read_state_file(&path).is_none());

        // A completed-run status with a repository that is not a string
        // (or missing) names nothing bindable: skip whole.
        let mut no_repo = success_document();
        no_repo
            .as_object_mut()
            .expect("object")
            .remove("repository");
        let path = write(dir.path(), &no_repo.to_string());
        assert!(read_state_file(&path).is_none());

        // A status outside the vocabulary is not invented into a report.
        let mut alien = success_document();
        alien["status"] = serde_json::json!("reconciling");
        let path = write(dir.path(), &alien.to_string());
        assert!(read_state_file(&path).is_none());
    }

    #[test]
    fn oversized_and_smuggled_documents_are_refused_whole() {
        let dir = tempfile::tempdir().expect("tempdir");

        // Bulk over the cap is skipped, never partially parsed.
        let mut huge = success_document();
        huge["instructions"] = serde_json::json!(["x".repeat(MAX_STATE_FILE_BYTES as usize)]);
        let path = write(dir.path(), &huge.to_string());
        assert!(
            read_state_file(&path).is_none(),
            "size cap holds the parser"
        );

        // Extra keys (the wire DTO refuses unknown fields) must not
        // smuggle identity through the reporter either.
        let mut smuggled = success_document();
        smuggled["user_id"] = serde_json::json!("someone-else");
        let path = write(dir.path(), &smuggled.to_string());
        assert!(
            read_state_file(&path).is_none(),
            "identity-bearing documents are dropped"
        );
    }

    #[test]
    fn cycle_reports_on_change_and_refresh_and_retries_after_failure() {
        let state = read_state_file_bytes(&success_document().to_string());
        let later = {
            let mut document = success_document();
            document["last_success_at"] = serde_json::json!("2026-12-23T12:00:00Z");
            read_state_file_bytes(&document.to_string())
        };

        let mut cycle = ReportCycle::default();
        let now = tokio::time::Instant::now();
        assert!(cycle.needs_report(&state, now), "first observation reports");
        cycle.record_success(&state, now);
        assert!(!cycle.needs_report(&state, now + Duration::from_secs(60)));
        assert!(
            cycle.needs_report(&later, now + Duration::from_secs(60)),
            "content change reports"
        );
        assert!(
            cycle.needs_report(&state, now + REFRESH_AFTER),
            "quiet snapshots refresh so server-side resets converge"
        );

        cycle.record_failure();
        assert!(
            cycle.needs_report(&state, now + Duration::from_secs(1)),
            "failures retry next tick"
        );
    }

    /// Helper: classify a document through a real temp file, exercising the
    /// same read path the loop uses.
    fn read_state_file_bytes(contents: &str) -> DotfilesStateRequest {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = write(dir.path(), contents);
        read_state_file(&path).expect("document reports")
    }
}
