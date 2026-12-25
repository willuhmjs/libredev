//! Public-API regressions for debug-log confinement and normal operation.
//! Deterministic swap-at-operation seams and enumeration-order injection are
//! unit-tested in `src/debuglogs.rs`; this file exercises static plants and the
//! same public writer/reader seams used by the agent. Written, not executed.

#![cfg(any(target_os = "linux", target_os = "macos"))]

use std::io::Write as _;
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;

use libredev_agent::debuglogs::{
    ACTIVE_LOG_NAME, DebugLogReadError, MARKER_PREFIX, ReadLimits, RotationConfig,
    RuntimeLogWriter, read_debug_logs,
};
use tracing_subscriber::fmt::MakeWriter as _;

fn append_event(writer: &RuntimeLogWriter, bytes: &[u8]) {
    let mut event = writer.make_writer();
    event.write_all(bytes).expect("buffer event");
    drop(event);
}

fn assert_mode(path: &Path, expected: u32) {
    let mode = std::fs::metadata(path)
        .expect("metadata")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, expected, "unexpected mode for {}", path.display());
}

#[test]
fn normal_create_reopen_append_read_round_trip_is_clean() {
    let temp = tempfile::tempdir().expect("tempdir");
    let root = temp.path().join("runtime");
    let config = RotationConfig {
        active_max_bytes: 1024,
        max_rotated_files: 3,
    };
    let writer = RuntimeLogWriter::create(&root, config).expect("create writer");
    append_event(&writer, b"2026-12-25T10:00:00Z one\n");
    drop(writer);

    let writer = RuntimeLogWriter::create(&root, config).expect("reopen writer");
    append_event(&writer, b"2026-12-25T10:00:01Z two\n");
    assert_eq!(writer.active_size().expect("active size"), 50);
    let outcome = read_debug_logs(&root, None, &ReadLimits::default()).expect("read logs");
    let text = String::from_utf8(outcome.body).expect("utf-8");
    assert!(!outcome.truncated, "normal round trip is complete: {text}");
    assert!(!text.contains(MARKER_PREFIX), "{text}");
    let one = text.find(" one\n").expect("first record");
    let two = text.find(" two\n").expect("second record");
    assert!(one < two, "chronological order: {text}");
    assert_mode(&root, 0o700);
    assert_mode(&root.join(ACTIVE_LOG_NAME), 0o600);
}

#[test]
fn writer_create_and_reopen_refuse_static_active_symlinks() {
    let temp = tempfile::tempdir().expect("tempdir");
    let target = temp.path().join("victim.log");
    std::fs::write(&target, "DO-NOT-APPEND\n").expect("target");

    let create_root = temp.path().join("create");
    std::fs::create_dir(&create_root).expect("create root");
    std::os::unix::fs::symlink(&target, create_root.join(ACTIVE_LOG_NAME)).expect("symlink");
    let error = RuntimeLogWriter::create(&create_root, RotationConfig::default())
        .expect_err("create through active symlink must fail");
    assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);

    let reopen_root = temp.path().join("reopen");
    let writer = RuntimeLogWriter::create(&reopen_root, RotationConfig::default()).expect("writer");
    drop(writer);
    std::fs::remove_file(reopen_root.join(ACTIVE_LOG_NAME)).expect("remove active");
    std::os::unix::fs::symlink(&target, reopen_root.join(ACTIVE_LOG_NAME)).expect("symlink");
    let error = RuntimeLogWriter::create(&reopen_root, RotationConfig::default())
        .expect_err("reopen through active symlink must fail");
    assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
    assert_eq!(
        std::fs::read_to_string(&target).expect("untouched target"),
        "DO-NOT-APPEND\n"
    );
}

#[test]
fn reader_refuses_static_active_and_rotated_symlinks_without_disclosure() {
    let temp = tempfile::tempdir().expect("tempdir");
    let target = temp.path().join("secret.log");
    std::fs::write(&target, "DO-NOT-READ\n").expect("target");

    let active_root = temp.path().join("active");
    std::fs::create_dir(&active_root).expect("active root");
    std::os::unix::fs::symlink(&target, active_root.join(ACTIVE_LOG_NAME)).expect("symlink");
    let error = read_debug_logs(&active_root, None, &ReadLimits::default())
        .expect_err("active symlink is an explicit refusal");
    match error {
        DebugLogReadError::Active { source, .. } => {
            assert_eq!(source.kind(), std::io::ErrorKind::PermissionDenied);
        }
        other => panic!("expected Active refusal, got {other:?}"),
    }

    let rotated_root = temp.path().join("rotated");
    std::fs::create_dir(&rotated_root).expect("rotated root");
    std::fs::write(
        rotated_root.join(ACTIVE_LOG_NAME),
        "2026-12-25T10:00:00Z safe\n",
    )
    .expect("active");
    std::os::unix::fs::symlink(&target, rotated_root.join("agent.log.1")).expect("symlink");
    let outcome = read_debug_logs(&rotated_root, None, &ReadLimits::default()).expect("read");
    let text = String::from_utf8(outcome.body).expect("utf-8");
    assert!(outcome.truncated);
    assert!(text.contains(&format!("{MARKER_PREFIX}REFUSED_ENTRY")), "{text}");
    assert!(text.contains("safe"), "{text}");
    assert!(!text.contains("DO-NOT-READ"), "target leaked: {text}");
    assert_eq!(
        std::fs::read_to_string(&target).expect("untouched target"),
        "DO-NOT-READ\n"
    );
}

#[test]
fn dangling_root_symlink_cannot_create_its_outside_target() {
    let temp = tempfile::tempdir().expect("tempdir");
    let outside = temp.path().join("must-not-be-created");
    let link = temp.path().join("dangling-root");
    std::os::unix::fs::symlink(&outside, &link).expect("dangling root symlink");

    let error = RuntimeLogWriter::create(&link, RotationConfig::default())
        .expect_err("dangling root symlink must fail no-follow open");
    assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
    assert!(!outside.exists(), "creation followed the dangling symlink");
}

#[test]
fn root_symlink_is_refused_without_chmod_or_read_through() {
    let temp = tempfile::tempdir().expect("tempdir");
    let actual = temp.path().join("actual");
    std::fs::create_dir(&actual).expect("actual root");
    std::fs::set_permissions(&actual, std::fs::Permissions::from_mode(0o755)).expect("mode");
    assert_mode(&actual, 0o755);
    std::fs::write(actual.join(ACTIVE_LOG_NAME), "2026-12-25T10:00:00Z secret\n")
        .expect("active");
    let link = temp.path().join("link");
    std::os::unix::fs::symlink(&actual, &link).expect("root symlink");

    let error = RuntimeLogWriter::create(&link, RotationConfig::default())
        .expect_err("writer must not follow root symlink");
    assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
    assert_mode(&actual, 0o755);

    let error = read_debug_logs(&link, None, &ReadLimits::default())
        .expect_err("reader must not follow root symlink");
    assert!(matches!(error, DebugLogReadError::Root { .. }));
}
