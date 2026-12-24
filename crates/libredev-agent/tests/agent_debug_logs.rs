//! Agent-side runtime debug-log integration (contract:
//! `reports/agent-runtime-debug-logs.md`).
//!
//! Covers the public seams the binary and the local API use together:
//! the rotating layer must coexist with the process-stream layer (never
//! replace it), writer-produced lines must satisfy the reader's cursor
//! grammar, and rotation/retention/permissions must hold through the public
//! API surface only.

#![cfg(unix)]

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use libredev_agent::debuglogs::{
    self, ACTIVE_LOG_NAME, DebugLogReadError, ReadLimits, RotationConfig, RuntimeLogWriter,
};
use tracing_subscriber::fmt::MakeWriter;
use tracing_subscriber::layer::SubscriberExt;

fn temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "libredev-agent-debuglogs-{label}-{}",
        uuid::Uuid::new_v4()
    ));
    std::fs::create_dir_all(&dir).expect("temp dir");
    dir
}

fn mode_of(path: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path).unwrap().permissions().mode() & 0o777
}

/// In-memory stand-in for the process-stream layer.
#[derive(Clone)]
struct Sink(Arc<Mutex<Vec<u8>>>);

struct SinkEvent {
    buffer: Vec<u8>,
    sink: Sink,
}

impl std::io::Write for SinkEvent {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.buffer.extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Drop for SinkEvent {
    fn drop(&mut self) {
        self.sink
            .0
            .lock()
            .expect("sink lock")
            .extend_from_slice(&std::mem::take(&mut self.buffer));
    }
}

impl<'a> MakeWriter<'a> for Sink {
    type Writer = SinkEvent;
    fn make_writer(&'a self) -> Self::Writer {
        SinkEvent {
            buffer: Vec::new(),
            sink: self.clone(),
        }
    }
}

/// Emit `messages` through a subscriber carrying BOTH a stand-in
/// process-stream layer and the rotating debug-log layer, proving the debug
/// layer is additive: one event, two sinks. Returns the process-stream text.
fn emit_through_both_layers(root: &Path, messages: &[&str]) -> String {
    let captured = Arc::new(Mutex::new(Vec::new()));
    let writer = RuntimeLogWriter::create(root, RotationConfig::default()).expect("writer");
    let subscriber = tracing_subscriber::registry::Registry::default()
        .with(
            tracing_subscriber::fmt::layer()
                .with_ansi(false)
                .with_writer(Sink(captured.clone())),
        )
        .with(debuglogs::runtime_log_layer(writer));
    tracing::subscriber::with_default(subscriber, || {
        for message in messages {
            tracing::info!(target: "integration", "{message}");
        }
    });
    String::from_utf8(std::mem::take(&mut *captured.lock().expect("sink lock")))
        .expect("captured stream text is utf-8")
}

#[test]
fn runtime_layer_is_additive_and_stamps_reader_parsable_timestamps() {
    let dir = temp_dir("layers");
    let root = debuglogs::debug_log_root(&dir);
    let stream_text =
        emit_through_both_layers(&root, &["first runtime line", "second runtime line"]);

    // Preservation: the process-stream half still received every event.
    assert!(stream_text.contains("first runtime line"), "{stream_text}");
    assert!(stream_text.contains("second runtime line"));

    // Debug file: same events, first token is an RFC 3339 timestamp (the
    // cursor contract), and the reader accepts a cursor right at "now".
    let active = std::fs::read_to_string(root.join(ACTIVE_LOG_NAME)).expect("active log");
    for line in active.lines().filter(|line| !line.is_empty()) {
        let token = line.split_whitespace().next().unwrap_or_default();
        chrono::DateTime::parse_from_rfc3339(token)
            .unwrap_or_else(|error| panic!("line {line:?} lacks an RFC 3339 start: {error}"));
    }
    let now = chrono::Utc::now();
    let outcome = debuglogs::read_debug_logs(&root, Some(now), &ReadLimits::default())
        .expect("read with a fresh cursor");
    assert!(
        outcome.body.is_empty(),
        "everything was written before `now`: {:?}",
        String::from_utf8_lossy(&outcome.body)
    );
    // A far-past cursor keeps everything: same records, untrimmed, and the
    // reader reports the read complete (not truncated).
    let before = chrono::DateTime::parse_from_rfc3339("2000-01-01T00:00:00Z")
        .expect("fixture cursor")
        .with_timezone(&chrono::Utc);
    let outcome = debuglogs::read_debug_logs(&root, Some(before), &ReadLimits::default())
        .expect("read with a past cursor");
    let text = String::from_utf8(outcome.body).expect("utf-8");
    assert!(
        text.contains("first runtime line") && text.contains("second runtime line"),
        "{text}"
    );
    assert!(!outcome.truncated, "a complete read is not truncated");
    let _ = std::fs::remove_dir_all(dir);
}

/// Append through the `MakeWriter` seam exactly as the fmt layer does
/// (borrow sink, write, drop flushes with rotation).
fn append_event(writer: &RuntimeLogWriter, bytes: &[u8]) -> std::io::Result<()> {
    let mut sink = writer.make_writer();
    sink.write_all(bytes)?;
    drop(sink);
    Ok(())
}

#[test]
fn rotation_retention_and_permissions_hold_through_the_public_api() {
    let dir = temp_dir("rotate-public");
    let root = debuglogs::debug_log_root(&dir);
    let writer = RuntimeLogWriter::create(
        &root,
        RotationConfig {
            active_max_bytes: 2_048,
            max_rotated_files: 3,
        },
    )
    .expect("writer");
    for n in 0..200 {
        append_event(
            &writer,
            format!("public record {n:03} {}\n", "p".repeat(60)).as_bytes(),
        )
        .expect("append");
    }

    // Retention bound: exactly the active file plus three rotated files.
    let names: Vec<String> = std::fs::read_dir(&root)
        .expect("read root")
        .map(|entry| {
            entry
                .expect("entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    assert_eq!(names.len(), 4, "active + 3 rotated, got {names:?}");

    // Permissions: owner-only root and files, explicit modes.
    assert_eq!(mode_of(&root), 0o700);
    assert_eq!(mode_of(&root.join(ACTIVE_LOG_NAME)), 0o600);
    assert_eq!(mode_of(&root.join("agent.log.1")), 0o600);

    // The reader stitches the generations chronologically and reports the
    // newest tail; the most recent record is present.
    let outcome = debuglogs::read_debug_logs(&root, None, &ReadLimits::default()).expect("read");
    let text = String::from_utf8(outcome.body).expect("utf-8");
    assert!(text.contains("public record 199"), "newest record present");
    if let (Some(older), Some(newer)) = (
        text.find("public record 050"),
        text.find("public record 199"),
    ) {
        assert!(older < newer, "chronological across rotations");
    }
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn missing_runtime_root_is_an_explicit_error_for_older_agents() {
    let dir = temp_dir("older-agent");
    let root = debuglogs::debug_log_root(&dir);
    // An agent that started before this feature never created the root:
    // the read fails explicitly, it never answers empty success bytes.
    let error = debuglogs::read_debug_logs(&root, None, &ReadLimits::default())
        .expect_err("missing root must fail");
    assert!(matches!(error, DebugLogReadError::Root { .. }), "{error}");
    let _ = std::fs::remove_dir_all(dir);
}
