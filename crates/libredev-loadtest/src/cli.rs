//! clap surface for `libredev loadtest <scenario>`.
//!
//! This module is the entire CLI seam: `libredev-cli` adds one
//! `Command::Loadtest(Box<libredev_loadtest::cli::LoadtestArgs>)` variant
//! and one dispatch arm calling [`run_cli`].

use crate::config::{
    CONFIG_SCHEMA_VERSION, ChaosConfig, Config, ConfigError, ScenarioId, ScenarioParams,
    TargetConfig,
};
use crate::driver::RestDriver;
use std::path::PathBuf;
use std::sync::Arc;
use thiserror::Error;

/// Everything that can stop the CLI before a report is produced.
#[derive(Debug, Error)]
pub enum CliError {
    /// Configuration parse/validation failure.
    #[error(transparent)]
    Config(#[from] ConfigError),
    /// A required input was provided by neither flag nor config.
    #[error("missing required input: {0}")]
    Missing(&'static str),
    /// Writing the result JSON failed.
    #[error("output error: {0}")]
    Io(#[from] std::io::Error),
}

/// Arguments for `libredev loadtest <scenario> [flags]`.
#[derive(clap::Args, Debug, Clone)]
pub struct LoadtestArgs {
    /// Scenario to run: connect_storm, reconnect_churn, stream_fanout,
    /// log_stream, notify_burst, rollup_under_load, replica_failure, or
    /// metadata_batch (spec 21 section 3).
    pub scenario: String,

    /// Versioned scenario config (see e2e/load/*.toml). Without one, the
    /// built-in GA-scale defaults for the scenario are used.
    #[arg(long)]
    pub config: Option<PathBuf>,

    /// Control-plane base URL; overrides `[target] base_url`.
    #[arg(long, env = "LIBREDEV_URL")]
    pub url: Option<String>,

    /// Admin API token; overrides the LIBREDEV_TOKEN environment value.
    #[arg(long, env = "LIBREDEV_TOKEN")]
    pub token: Option<String>,

    /// Prometheus endpoint for telemetry-backed checks; overrides
    /// `[target] metrics_url`. Checks whose metric is missing from it
    /// report BLOCKED, never green.
    #[arg(long, env = "LIBREDEV_LOADTEST_METRICS_URL")]
    pub metrics_url: Option<String>,

    /// Template every workload workspace is created from; overrides
    /// `[target] template_id`.
    #[arg(long)]
    pub template_id: Option<String>,

    /// Write the versioned result JSON (e2e/load/result.schema.json) here.
    #[arg(long)]
    pub output: Option<PathBuf>,

    /// Build digest under test, recorded in result metadata.
    #[arg(
        long,
        env = "LIBREDEV_LOADTEST_BUILD_DIGEST",
        default_value = "unknown"
    )]
    pub digest: String,
}

/// Execute one scenario run and return the process exit code
/// (0 PASS, 1 FAIL, 2 BLOCKED).
pub async fn run_cli(args: LoadtestArgs) -> Result<i32, CliError> {
    let scenario: ScenarioId = args.scenario.parse()?;
    let mut config = match &args.config {
        Some(path) => {
            let config = Config::from_path(path)?;
            if config.scenario() != scenario {
                return Err(CliError::Config(ConfigError::Invalid(format!(
                    "config {} declares scenario `{}`, but `{scenario}` was requested",
                    path.display(),
                    config.scenario()
                ))));
            }
            config
        }
        None => Config {
            schema_version: CONFIG_SCHEMA_VERSION,
            scale: "ga".to_owned(),
            target: TargetConfig::default(),
            chaos: ChaosConfig::default(),
            params: ScenarioParams::default_for(scenario),
        },
    };
    if let Some(url) = args.url {
        config.target.base_url = Some(url);
    }
    if let Some(metrics_url) = args.metrics_url {
        config.target.metrics_url = Some(metrics_url);
    }
    if let Some(template_id) = args.template_id {
        config.target.template_id = Some(template_id);
    }
    let base_url = config.target.base_url.clone().ok_or(CliError::Missing(
        "target.base_url ([target].base_url or --url)",
    ))?;

    let driver = Arc::new(RestDriver::new(
        &base_url,
        args.token.as_deref(),
        config.target.clone(),
        config.chaos.clone(),
    ));
    let config_path = args
        .config
        .as_ref()
        .and_then(|path| path.to_str())
        .map(str::to_owned);
    let report = crate::run::run(&config, driver, config_path.as_deref(), &args.digest).await;

    let outcome = &report.scenarios[0];
    println!(
        "loadtest {} (scale {}, run {}): {} [{}]",
        outcome.scenario,
        outcome.scale,
        report.environment.run_tag,
        report.aggregate.status,
        report.environment.config_hash
    );
    for check in &outcome.checks {
        println!(
            "  {:<10} {:<32} {} {:>12}  {}",
            match check.status {
                crate::report::CheckStatus::Pass => "PASS",
                crate::report::CheckStatus::Fail => "FAIL",
                crate::report::CheckStatus::Blocked => "BLOCKED",
                crate::report::CheckStatus::NotRun => "NOT_RUN",
            },
            check.name,
            check.threshold,
            check
                .observed
                .map_or_else(|| "-".to_owned(), |value| format!("{value:.3}")),
            check.detail.clone().unwrap_or_default()
        );
    }
    if let Some(error) = &outcome.error {
        println!("  scenario incomplete: {error}");
    }
    println!(
        "  cleanup: {} released, {} failed",
        outcome.cleanup.released, outcome.cleanup.failed
    );
    if let Some(path) = &args.output {
        std::fs::write(path, report.to_json_string())?;
        println!("  result JSON: {}", path.display());
    }
    Ok(report.aggregate.exit_code)
}
