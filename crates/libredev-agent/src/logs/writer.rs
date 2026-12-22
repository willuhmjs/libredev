//! Line splitter and level tagger feeding a [`crate::logs::LogSender`],
//! teeing each line to the script's on-disk log file.

use std::io::Write;
use std::sync::{Arc, Mutex};

use libredev_agent_api::LogLevel;

use crate::logs::LogSender;

/// Sends child-process output as log lines: stdout lines arrive as `info`,
/// stderr lines as `error` (spec 07 `LogsWriter`). Input is split on newlines;
/// a trailing partial line is buffered until the next write or [`Self::finish`].
pub struct LogsWriter {
    sender: Arc<LogSender>,
    source_id: String,
    level: LogLevel,
    partial: Mutex<String>,
    file: Mutex<Option<std::fs::File>>,
}

impl LogsWriter {
    #[must_use]
    pub fn new(sender: Arc<LogSender>, source_id: String, level: LogLevel) -> Self {
        Self {
            sender,
            source_id,
            level,
            partial: Mutex::new(String::new()),
            file: Mutex::new(None),
        }
    }

    /// Tee lines to `path` (parent directories created). Failures are
    /// returned alongside the writer: shipping is the primary sink.
    #[must_use]
    pub fn with_log_file(mut self, path: &std::path::Path) -> (Self, Option<std::io::Error>) {
        if let Some(dir) = path.parent() {
            if let Err(e) = std::fs::create_dir_all(dir) {
                return (self, Some(e));
            }
        }
        match std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
        {
            Ok(file) => {
                self.file = Mutex::new(Some(file));
                (self, None)
            }
            Err(e) => (self, Some(e)),
        }
    }

    /// Feed a raw read chunk from the child pipe.
    pub fn write_data(&self, data: &[u8]) {
        let text = String::from_utf8_lossy(data);
        let mut partial = self.partial.lock().expect("writer lock poisoned");
        partial.push_str(&text);
        while let Some(pos) = partial.find('\n') {
            let line: String = partial.drain(..=pos).collect();
            self.emit(line.trim_end_matches(['\n', '\r']));
        }
    }

    /// Flush any unterminated trailing line (call once when the pipe closes).
    pub fn finish(&self) {
        let tail = std::mem::take(&mut *self.partial.lock().expect("writer lock poisoned"));
        if !tail.is_empty() {
            self.emit(&tail);
        }
    }

    /// Write one pre-made line (used for agent-authored warnings).
    pub fn emit(&self, line: &str) {
        {
            let mut guard = self.file.lock().expect("writer lock poisoned");
            if let Some(file) = guard.as_mut() {
                let _ = writeln!(file, "{line}");
            }
        }
        self.sender.enqueue(&self.source_id, self.level, line);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::MockApi;
    use libredev_agent_api::LogLimits;

    #[test]
    fn splits_lines_and_buffers_partial() {
        let api = Arc::new(MockApi::default());
        let sender = Arc::new(LogSender::new(
            api,
            LogLimits::default(),
            std::env::temp_dir(),
            1 << 20,
        ));
        let writer = LogsWriter::new(sender.clone(), "s".into(), LogLevel::Info);
        writer.write_data(b"one\ntwo\nthr");
        writer.finish();
        // Queued bytes prove three lines reached the sender.
        assert_eq!(
            sender.queued_bytes(),
            "one".len() + "two".len() + "thr".len()
        );
    }
}
