//! Boot-time operations seam: the two things a process must do once, before
//! it serves, that belong to operations rather than to any domain module.
//!
//! - [`log_config_warnings`]: the config engine is log-free by design (spec
//!   17 section 2.5); the process that owns the tracing subscriber records
//!   the compatibility notices, and warnings name configuration keys, never
//!   values.
//! - [`init_tracing`]: the standard-OTLP init of spec 17 section 2.4,
//!   delegated to `libredev_common::tracing_setup::maybe_init` behind the
//!   cargo feature `otel`. Without the feature, and with `trace.enable`
//!   false, a boot gets the plain redacting log subscriber and zero
//!   outbound capability (spec 17 section 2.8).
//!
//! Wiring point: the caller that resolves configuration hands its
//! `ResolvedConfig` warnings to [`crate::AppState::with_config_warnings`]
//! and calls [`init_tracing`] before [`crate::serve`]. The CLI's `server start`
//! already delegates logging/OTLP installation to this seam before connecting
//! the pool, and retains the returned trace handle for the process lifetime.

use libredev_config::{ConfigWarning, ServerConfig};

/// Record config compatibility notices once at startup (spec 17 section
/// 2.5). A [`ConfigWarning`] renders the supplied key, its layer, and its
/// canonical replacement; no value crosses this function.
pub fn log_config_warnings(warnings: &[ConfigWarning]) {
    for warning in warnings {
        tracing::warn!(
            supplied = %warning.supplied,
            canonical = %warning.canonical,
            "configuration compatibility notice: {warning}"
        );
    }
}

/// The tracing-suppression handle that keeps OTLP export flushing until the
/// process exits. With the `otel` feature this is the common
/// `TraceHandle`; without it no exporter exists to hold, so the type is
/// inhabited by nothing and [`init_tracing`] never returns one.
#[cfg(feature = "otel")]
pub type TraceHandle = libredev_common::tracing_setup::TraceHandle;

/// OTLP-free build: no handle type, and no outbound path compiled in.
#[cfg(not(feature = "otel"))]
#[derive(Debug)]
pub enum TraceHandle {}

/// Install logging plus, when enabled and compiled in, OTLP span export
/// (spec 17 sections 2.4/2.8/2.9). The gate is checked before any exporter
/// is constructed: `trace.enable` false takes the common `maybe_init` fast
/// path (plain logging subscriber, `Ok(None)`), and an `otel`-less binary
/// cannot export at all. Endpoint, TLS, and auth come only from the
/// standard `OTEL_EXPORTER_OTLP_*` environment variables.
///
/// Returns the handle that keeps export alive; the caller must hold it for
/// the process lifetime (dropping it flushes and shuts tracing down).
///
/// # Errors
///
/// Propagates subscriber-installation and exporter construction failures.
#[cfg(feature = "otel")]
pub fn init_tracing(
    config: &ServerConfig,
) -> Result<Option<TraceHandle>, Box<dyn std::error::Error + Send + Sync>> {
    let options = libredev_common::tracing_setup::TraceOptions {
        log: log_options(config),
        enable: config.tracing.enable,
    };
    libredev_common::tracing_setup::maybe_init(&options)
}

/// [`init_tracing`] for binaries built without the `otel` feature: installs
/// the redacting log subscriber and records an honest notice when the
/// operator asked for export this binary cannot provide (spec 17 section
/// 2.8's "zero outbound unless configured" holds trivially here).
///
/// # Errors
///
/// Propagates subscriber-installation failures.
#[cfg(not(feature = "otel"))]
pub fn init_tracing(
    config: &ServerConfig,
) -> Result<Option<TraceHandle>, Box<dyn std::error::Error + Send + Sync>> {
    libredev_common::logging::init(&log_options(config))?;
    if config.tracing.enable {
        tracing::warn!(
            "trace export is enabled but this binary was built without the `otel` feature; \
             logging only, no spans leave the process"
        );
    }
    Ok(None)
}

/// Map the deployment's logging section onto the common subscriber options.
fn log_options(config: &ServerConfig) -> libredev_common::LogOptions {
    libredev_common::LogOptions {
        filter: config.log.filter.clone(),
        format: match config.log.format {
            Some(libredev_config::LogFormat::Human) => libredev_common::LogFormat::Human,
            Some(libredev_config::LogFormat::Json) => libredev_common::LogFormat::Json,
            None => libredev_common::LogFormat::Auto,
        },
        file: config.log.file.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn warnings_render_keys_never_values() {
        // Display is the key-only renderer the engine ships; assert the
        // seam logs through it (and that Display itself carries no value
        // concept: the struct has no value field to leak).
        let warning = ConfigWarning {
            supplied: "LIBREDEV_PROMETHEUS_ADDRESS".to_owned(),
            canonical: "metrics.address".to_owned(),
            source: libredev_config::ValueSource::Env,
        };
        let rendered = warning.to_string();
        assert!(rendered.contains("LIBREDEV_PROMETHEUS_ADDRESS"));
        assert!(rendered.contains("metrics.address"));
        assert!(rendered.contains("env"));
        log_config_warnings(std::slice::from_ref(&warning));
    }

    #[test]
    fn empty_warning_list_is_a_no_op() {
        log_config_warnings(&[]);
    }

    #[test]
    fn log_options_preserve_filter_format_and_file() {
        let mut config = ServerConfig::default();
        config.log.filter = Some("info,libredev_server=debug".to_owned());
        config.log.format = Some(libredev_config::LogFormat::Human);
        config.log.file = Some(std::path::PathBuf::from("operator-selected.log"));

        let options = log_options(&config);
        assert_eq!(options.filter.as_deref(), config.log.filter.as_deref());
        assert_eq!(options.format, libredev_common::LogFormat::Human);
        assert_eq!(options.file, config.log.file);
    }
}
