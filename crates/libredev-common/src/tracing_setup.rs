//! OpenTelemetry tracing setup, compiled only with the `otel` feature
//! (spec 17 section 2.4).
//!
//! Standard OTLP/gRPC export and nothing else: no vendor SDKs are compiled
//! in (no Honeycomb/DataDog), the endpoint/TLS/auth come entirely from the
//! standard `OTEL_EXPORTER_OTLP_*` environment variables, and export happens
//! ONLY when an operator explicitly turns it on (`--trace-enable` /
//! `LIBREDEV_TRACE_ENABLE`, spec 17 sections 2.4 and 2.8). When tracing is
//! not enabled [`maybe_init`] installs the redacting log subscriber from
//! [`crate::logging`] and creates zero outbound capability: no exporter, no
//! provider, no connection.
//!
//! Credential discipline (spec 17 section 2.4): span attributes must never
//! carry request bodies or `Authorization`/`Cookie` headers. Instrumentation
//! in the server lane names attributes explicitly; anything free-form that
//! could contain a secret must first pass through [`crate::redact`]
//! ([`crate::redact::is_sensitive_field`] rejects the name outright). The
//! fmt layers installed here run every field through the same redaction
//! rules, so the log copy of a span's fields is scrubbed even if a call site
//! gets it wrong.

use opentelemetry::propagation::TextMapCompositePropagator;
use opentelemetry::trace::TracerProvider as _;
use opentelemetry_sdk::propagation::{BaggagePropagator, TraceContextPropagator};
use opentelemetry_sdk::trace::{Sampler, SdkTracerProvider};
use tracing_subscriber::{fmt, layer::SubscriberExt, registry};

/// Configuration for [`init`] and [`maybe_init`].
#[derive(Debug, Clone, Default)]
pub struct TraceOptions {
    /// Logging options for the fmt layer installed alongside tracing.
    pub log: crate::LogOptions,
    /// Explicit opt-in (`--trace-enable` / `LIBREDEV_TRACE_ENABLE`, spec 17
    /// section 2.9). Default false: unconfigured processes must have zero
    /// outbound capability.
    pub enable: bool,
}

/// Parse the flag-style truthiness used by `LIBREDEV_TRACE_ENABLE`.
#[must_use]
pub fn parse_enable(value: &str) -> bool {
    matches!(
        value.trim().to_ascii_lowercase().as_str(),
        "1" | "true" | "yes" | "on"
    )
}

impl TraceOptions {
    /// Read `LIBREDEV_TRACE_ENABLE` on top of [`crate::LogOptions::from_env`].
    #[must_use]
    pub fn from_env() -> Self {
        Self {
            log: crate::LogOptions::from_env(),
            enable: std::env::var("LIBREDEV_TRACE_ENABLE").is_ok_and(|v| parse_enable(&v)),
        }
    }
}

/// Keeps the tracer provider alive; dropping it flushes and shuts export down
/// (spec 17 section 2.6 step 7: shutdown tracing provider, force-flush spans).
#[must_use = "dropping the handle immediately shuts tracing down"]
pub struct TraceHandle {
    provider: SdkTracerProvider,
}

impl TraceHandle {
    /// Flush pending spans without waiting for the batch tick.
    ///
    /// # Errors
    ///
    /// Propagates exporter failures from the batch processor.
    pub fn force_flush(&self) -> opentelemetry_sdk::error::OTelSdkResult {
        self.provider.force_flush()
    }
}

impl Drop for TraceHandle {
    fn drop(&mut self) {
        let _ = self.provider.force_flush();
        let _ = self.provider.shutdown();
    }
}

/// Install logging plus an OTLP-backed tracing layer as the global subscriber,
/// unconditionally (the caller has already decided export is wanted).
///
/// Exporter endpoint, TLS, and auth come from `OTEL_EXPORTER_OTLP_*` env vars;
/// nothing vendor-specific is compiled in (spec 17 section 2.8).
///
/// # Errors
///
/// Returns an error if the OTLP exporter or subscriber installation fails.
pub fn init(
    options: &TraceOptions,
) -> Result<TraceHandle, Box<dyn std::error::Error + Send + Sync>> {
    // Validate and open the log destination before constructing an exporter or
    // changing the process-wide OpenTelemetry provider. An invalid log path
    // therefore cannot cause partial exporter initialization.
    let log_writer = crate::logging::make_writer(&options.log)?;
    let exporter = opentelemetry_otlp::SpanExporter::builder()
        .with_tonic()
        .build()?;
    let provider = SdkTracerProvider::builder()
        .with_batch_exporter(exporter)
        .with_sampler(Sampler::parent_based(Sampler::AlwaysOn))
        .build();

    opentelemetry::global::set_tracer_provider(provider.clone());
    opentelemetry::global::set_text_map_propagator(TextMapCompositePropagator::new(vec![
        Box::new(TraceContextPropagator::new()),
        Box::new(BaggagePropagator::new()),
    ]));

    let tracer = provider.tracer("libredev");
    let filter = options.log.env_filter();
    let formatter = crate::logging::redacting_format(options.log.format);
    let subscriber = registry::Registry::default()
        .with(filter)
        .with(
            fmt::layer()
                .event_format(formatter)
                .with_writer(log_writer),
        )
        .with(tracing_opentelemetry::layer().with_tracer(tracer));
    tracing::subscriber::set_global_default(subscriber)?;

    Ok(TraceHandle { provider })
}

/// Gate first, configure second: with `enable` false this installs plain
/// [`crate::logging::init`] and returns `Ok(None)` without touching any
/// exporter code, so an unconfigured process has no OTLP connection and no
/// endpoint to dial (spec 17 section 2.8: "OTLP endpoint is only ever what
/// the operator's env vars say"). With `enable` true it defers to [`init`],
/// where the endpoint itself still comes only from `OTEL_EXPORTER_OTLP_*`.
///
/// # Errors
///
/// Propagates [`init`] / [`crate::logging::init`] failures.
pub fn maybe_init(
    options: &TraceOptions,
) -> Result<Option<TraceHandle>, Box<dyn std::error::Error + Send + Sync>> {
    if !options.enable {
        crate::logging::init(&options.log)?;
        return Ok(None);
    }
    init(options).map(Some)
}

/// Trace and span ids of the current span as hex strings, for the
/// `X-Trace-ID`/`X-Span-ID` response headers. `(None, None)` outside a span.
#[must_use]
pub fn current_trace_ids() -> (Option<String>, Option<String>) {
    use opentelemetry::trace::TraceContextExt as _;
    use tracing_opentelemetry::OpenTelemetrySpanExt as _;

    let cx = tracing::Span::current().context();
    let span = cx.span();
    let ctx = span.span_context();
    if !ctx.is_valid() {
        return (None, None);
    }
    (
        Some(ctx.trace_id().to_string()),
        Some(ctx.span_id().to_string()),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_absent_outside_spans() {
        let (trace, span) = current_trace_ids();
        assert!(trace.is_none());
        assert!(span.is_none());
    }

    #[test]
    fn export_is_off_by_default_and_parses_flags() {
        // Default options must not enable export (spec 17 section 2.8).
        assert!(!TraceOptions::default().enable);
        for on in ["1", "true", "TRUE", "yes", "on"] {
            assert!(parse_enable(on), "{on} must enable");
        }
        for off in ["", "0", "false", "no", "off", "banana"] {
            assert!(!parse_enable(off), "{off} must not enable");
        }
    }

    #[test]
    fn maybe_init_disabled_installs_logging_without_a_handle() {
        // The disabled path must not construct an exporter. It installs the
        // global log subscriber, so this test owns the global for the process
        // run; assert only on the returned handle (None = zero outbound).
        let handle = maybe_init(&TraceOptions::default())
            .expect("disabled init must not fail building an exporter");
        assert!(handle.is_none(), "unconfigured tracing must be a no-op");
    }
}
