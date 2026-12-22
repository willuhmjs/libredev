//! Process-wide logging initialization (spec 17 section 2.5).
//!
//! One `tracing-subscriber` registry with an `EnvFilter` and exactly one
//! format: human or JSON, both built on the [`crate::redact`] rules so no
//! secret can reach an encoder no matter which layer wrote it. `LogFormat::Auto`
//! picks human when stderr is a TTY, JSON otherwise.
//!
//! JSON field contract (stable API): `timestamp` (RFC3339, microseconds),
//! `level`, `target`, `message`, `span_id` when inside a span, plus every
//! event field, alphabetically. Fields whose name matches a redaction rule
//! ([`crate::redact::is_sensitive_field`]) are replaced with `[redacted]`, and
//! all string values pass through [`crate::redact::scrub_text`] so tokens and
//! credentials embedded in prose, errors, and Debug output are removed at the
//! layer boundary. Trace/span correlation ids for response headers come from
//! [`crate::tracing_setup::current_trace_ids`] when the `otel` feature is on.

use std::io::IsTerminal;
use std::sync::{Arc, Mutex};

use serde_json::{Map, Value};
use tracing::field::{Field, Visit};
use tracing_subscriber::fmt::FmtContext;
use tracing_subscriber::fmt::MakeWriter;
use tracing_subscriber::fmt::format::{FormatEvent, FormatFields, Writer};
use tracing_subscriber::registry::{self, LookupSpan};
use tracing_subscriber::{EnvFilter, fmt, layer::SubscriberExt};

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
#[derive(Debug, Clone, Default)]
pub struct LogOptions {
    /// `EnvFilter` directives (e.g. `info,libredev_server=debug`).
    /// Falls back to `LIBREDEV_LOG_FILTER`, then `RUST_LOG`, then `info`.
    pub filter: Option<String>,
    /// Format choice.
    pub format: LogFormat,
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

    /// Read `LIBREDEV_LOG_FILTER` (preferred) or `RUST_LOG`, and
    /// `LIBREDEV_LOG_FORMAT`.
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
        Self { filter, format }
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
            Value::String(crate::redact::scrub_text(value)),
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
            Value::String(crate::redact::scrub_text(&format!("{value:?}"))),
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
            let mut doc = Map::new();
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
            // serde_json::Map is a BTreeMap without preserve_order, so the
            // emitted key order is deterministic (alphabetical).
            writeln!(writer, "{}", Value::Object(doc))
        }
    }
}

/// Install the global subscriber with a redacting encoder.
///
/// Idempotent-friendly wrappers should call this once per process; a second
/// call returns an error rather than panicking.
///
/// # Errors
///
/// Returns an error if a global default subscriber is already installed.
pub fn init(options: &LogOptions) -> Result<(), tracing::subscriber::SetGlobalDefaultError> {
    let base = registry::Registry::default().with(options.env_filter());
    let formatter = match options.format.resolve() {
        LogFormat::Human => RedactingFormat::human(),
        _ => RedactingFormat::json(),
    };
    tracing::subscriber::set_global_default(base.with(fmt::layer().event_format(formatter)))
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
        let opts = LogOptions::default()
            .with_filter("debug")
            .with_format(LogFormat::Json);
        assert_eq!(opts.filter.as_deref(), Some("debug"));
        assert_eq!(opts.format, LogFormat::Json);
        // Must not panic on malformed directives.
        let _ = LogOptions::default().with_filter("!!!bad").env_filter();
        let _ = LogOptions::from_env();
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
}
