//! clap surface for `libredev loadtest <scenario>`.
//!
//! This module is the entire CLI seam: `libredev-cli` adds one
//! `Command::Loadtest(Box<libredev_loadtest::cli::LoadtestArgs>)` variant
//! and one dispatch arm calling [`run_cli_with_context`]. The loadtest crate
//! owns the input/context types so this dependency points in only one
//! direction; in particular, it never depends on `libredev-cli`.

use crate::config::{
    CONFIG_SCHEMA_VERSION, ChaosConfig, Config, ConfigError, ScenarioId, ScenarioParams,
    TargetConfig,
};
use crate::driver::{LoadDriver, RestDriver};
use std::collections::BTreeMap;
use std::io::Write as _;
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
    /// A stored credential's deployment scope does not match the final target.
    #[error("stored session token credential isolation: {0}")]
    CredentialIsolation(&'static str),
    /// Writing the result JSON or an injected CLI stream failed.
    #[error("output error: {0}")]
    Io(#[from] std::io::Error),
}

/// Arguments for `libredev loadtest <scenario> [flags]`.
///
/// Environment resolution deliberately does not live in clap attributes.
/// [`run_cli_with_context`] applies the injected environment/context
/// precedence exactly once; clap otherwise reads process-global state before
/// `libredev_cli::execute` can supply its `Env`.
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
    #[arg(long)]
    pub url: Option<String>,

    /// Admin API token; overrides the LIBREDEV_TOKEN environment value.
    #[arg(long)]
    pub token: Option<String>,

    /// Prometheus endpoint for telemetry-backed checks; overrides
    /// `[target] metrics_url`. Checks whose metric is missing from it
    /// report BLOCKED, never green.
    #[arg(long)]
    pub metrics_url: Option<String>,

    /// Template every workload workspace is created from; overrides
    /// `[target] template_id`.
    #[arg(long)]
    pub template_id: Option<String>,

    /// Write the versioned result JSON (e2e/load/result.schema.json) here.
    #[arg(long)]
    pub output: Option<PathBuf>,

    /// Build digest under test, recorded in result metadata. `None` lets the
    /// injected environment supply `LIBREDEV_LOADTEST_BUILD_DIGEST` before
    /// the honest `unknown` fallback; an explicit `--digest unknown` still
    /// wins because clap preserves the flag layer as `Some("unknown")`.
    #[arg(long)]
    pub digest: Option<String>,
}

/// One resolved environment layer and, when a deprecated alias supplied the
/// value, its single user-facing notice.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ResolvedLoadtestEnv {
    pub value: Option<String>,
    pub deprecation_notice: Option<String>,
}

/// Loadtest-owned environment snapshot. This mirrors the CLI's injectable
/// `Env` without depending on that crate and gives direct `run_cli` callers
/// the same canonical-first, deprecated-alias-second behavior.
#[derive(Debug, Clone, Default)]
pub struct LoadtestEnv(BTreeMap<String, String>);

impl LoadtestEnv {
    /// Snapshot the process environment for the backwards-compatible
    /// [`run_cli`] wrapper. New embedders should supply their own snapshot
    /// through [`LoadtestCliContext`] instead.
    #[must_use]
    pub fn from_process() -> Self {
        Self(
            std::env::vars_os()
                .filter_map(|(key, value)| Some((key.into_string().ok()?, value.into_string().ok()?)))
                .collect(),
        )
    }

    /// Add or replace one variable (builder style).
    #[must_use]
    pub fn with(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.0.insert(key.into(), value.into());
        self
    }

    /// Look up one exact variable name.
    #[must_use]
    pub fn get(&self, key: &str) -> Option<&str> {
        self.0.get(key).map(String::as_str)
    }

    /// Resolve `LIBREDEV_*` before its one-for-one deprecated `CODER_*`
    /// alias. The notice is returned only when the alias actually supplies
    /// the value, so an overridden alias is neither honored nor announced.
    #[must_use]
    pub fn resolve(&self, canonical: &str) -> ResolvedLoadtestEnv {
        if let Some(value) = self.get(canonical) {
            return ResolvedLoadtestEnv {
                value: Some(value.to_owned()),
                deprecation_notice: None,
            };
        }
        let Some(suffix) = canonical.strip_prefix("LIBREDEV_") else {
            return ResolvedLoadtestEnv::default();
        };
        let legacy = format!("CODER_{suffix}");
        let Some(value) = self.get(&legacy) else {
            return ResolvedLoadtestEnv::default();
        };
        ResolvedLoadtestEnv {
            value: Some(value.to_owned()),
            deprecation_notice: Some(format!(
                "{legacy} is deprecated; set {canonical} instead (support for {legacy} will be removed in a future release)"
            )),
        }
    }
}

/// Construct the live driver after the runner has resolved the final URL,
/// token, and target configuration.
///
/// The CLI uses this seam to map its already-resolved
/// `Arc<rustls::ClientConfig>` into `libredev_client::Client::with_tls` (or
/// `anonymous_with_tls`) without making `libredev-loadtest` depend on either
/// `libredev-cli` or a second directly declared rustls dependency. Tests can
/// alternatively inject a fake `LoadDriver` and perform no I/O.
pub type LoadtestDriverFactory<'a> = dyn Fn(
        &str,
        Option<&str>,
        TargetConfig,
        ChaosConfig,
    ) -> Arc<dyn LoadDriver>
    + 'a;

/// A session-store credential and the deployment scope that issued it.
///
/// This is separate from the explicit `token` layer so a local URL override
/// can never make a stored bearer follow a different deployment.
#[derive(Clone, PartialEq, Eq)]
pub struct StoredLoadtestToken {
    pub token: String,
    pub url: Option<String>,
}

/// Resolved inputs and destinations for one loadtest CLI invocation.
///
/// `url`, `token`, `metrics_url`, and `build_digest` are the outer context's
/// resolved fallback layer. Explicit [`LoadtestArgs`] flags win over these
/// values, which in turn win over file config/defaults. `stored_token` is a
/// separate scope-checked layer used only when its URL equals the final
/// normalized target. The CLI maps its existing `Env`, `Context`, streams,
/// and TLS policy into this type; the compatibility [`run_cli`] wrapper maps
/// process env and stdio instead.
pub struct LoadtestCliContext<'a> {
    pub url: Option<String>,
    pub token: Option<String>,
    pub stored_token: Option<StoredLoadtestToken>,
    pub metrics_url: Option<String>,
    pub build_digest: Option<String>,
    /// Notices not already emitted by the outer CLI. The runner writes each
    /// exactly once to `err`; values are never included in these notices.
    pub deprecation_notices: Vec<String>,
    pub driver_factory: Option<&'a LoadtestDriverFactory<'a>>,
    pub out: &'a mut dyn std::io::Write,
    pub err: &'a mut dyn std::io::Write,
}

/// Execute one scenario with process env and stdio.
///
/// This compatibility wrapper preserves the existing `run_cli(args)` entry
/// point. New code, especially `libredev-cli`, should use
/// [`run_cli_with_context`] so no process-global env or print macro is read.
/// The returned code is 0 PASS, 1 FAIL, or 2 BLOCKED.
pub async fn run_cli(args: LoadtestArgs) -> Result<i32, CliError> {
    let env = LoadtestEnv::from_process();
    let url = env.resolve("LIBREDEV_URL");
    let token = env.resolve("LIBREDEV_TOKEN");
    let metrics_url = env.resolve("LIBREDEV_LOADTEST_METRICS_URL");
    let build_digest = env.resolve("LIBREDEV_LOADTEST_BUILD_DIGEST");
    let deprecation_notices = [&url, &token, &metrics_url, &build_digest]
        .into_iter()
        .filter_map(|resolved| resolved.deprecation_notice.clone())
        .collect();
    let mut out = std::io::stdout();
    let mut err = std::io::stderr();
    let context = LoadtestCliContext {
        url: url.value,
        token: token.value,
        stored_token: None,
        metrics_url: metrics_url.value,
        build_digest: build_digest.value,
        deprecation_notices,
        driver_factory: None,
        out: &mut out,
        err: &mut err,
    };
    run_cli_with_context(args, context).await
}

/// Execute one scenario with explicitly resolved inputs and injected streams.
///
/// Flag > resolved environment/context > file config > default is applied
/// here, once. The outer CLI has already resolved its standard URL/session
/// token and deprecated aliases; loadtest-specific values arrive in this
/// context. No clap `env` attribute or process-global print macro participates
/// in this path. The returned code is 0 PASS, 1 FAIL, or 2 BLOCKED.
#[allow(clippy::too_many_lines)] // one authoritative config -> driver -> render pipeline
pub async fn run_cli_with_context(
    args: LoadtestArgs,
    context: LoadtestCliContext<'_>,
) -> Result<i32, CliError> {
    let LoadtestCliContext {
        url: context_url,
        token: context_token,
        stored_token: context_stored_token,
        metrics_url: context_metrics_url,
        build_digest: context_build_digest,
        deprecation_notices,
        driver_factory,
        out,
        err,
    } = context;
    for notice in deprecation_notices {
        writeln!(&mut *err, "warning: {notice}")?;
    }

    let LoadtestArgs {
        scenario,
        config: config_path,
        url,
        token,
        metrics_url,
        template_id,
        output,
        digest,
    } = args;
    let scenario: ScenarioId = scenario.parse()?;
    let mut config = match &config_path {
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
    if let Some(url) = url.or(context_url) {
        config.target.base_url = Some(url);
    }
    if let Some(metrics_url) = metrics_url.or(context_metrics_url) {
        config.target.metrics_url = Some(metrics_url);
    }
    if let Some(template_id) = template_id {
        config.target.template_id = Some(template_id);
    }
    let base_url = config.target.base_url.clone().ok_or(CliError::Missing(
        "target.base_url ([target].base_url or --url)",
    ))?;
    let explicit_token = token.or(context_token);
    let token = match (explicit_token, context_stored_token) {
        (Some(token), _) => Some(token),
        (None, Some(stored)) => {
            let origin = stored.url.as_deref().and_then(normalized_base_url);
            let destination = normalized_base_url(&base_url);
            if origin.is_some() && origin == destination {
                Some(stored.token)
            } else {
                return Err(CliError::CredentialIsolation(
                    "the stored token belongs to a different or unknown deployment and was not sent; pass --token or set LIBREDEV_TOKEN/LIBREDEV_SESSION_TOKEN",
                ));
            }
        }
        (None, None) => None,
    };
    let digest = digest
        .or(context_build_digest)
        .unwrap_or_else(|| "unknown".to_owned());

    let driver: Arc<dyn LoadDriver> = match driver_factory {
        Some(factory) => factory(
            &base_url,
            token.as_deref(),
            config.target.clone(),
            config.chaos.clone(),
        ),
        None => Arc::new(RestDriver::new(
            &base_url,
            token.as_deref(),
            config.target.clone(),
            config.chaos.clone(),
        )),
    };
    let config_path = config_path
        .as_ref()
        .and_then(|path| path.to_str())
        .map(str::to_owned);
    let mut report =
        crate::run::run(&config, driver, config_path.as_deref(), &digest).await;
    redact_report(&mut report, token.as_deref());

    let outcome = &report.scenarios[0];
    writeln!(
        &mut *out,
        "loadtest {} (scale {}, run {}): {} [{}]",
        outcome.scenario,
        outcome.scale,
        report.environment.run_tag,
        report.aggregate.status,
        report.environment.config_hash
    )?;
    for check in &outcome.checks {
        writeln!(
            &mut *out,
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
        )?;
    }
    if let Some(error) = &outcome.error {
        writeln!(&mut *out, "  scenario incomplete: {error}")?;
    }
    writeln!(
        &mut *out,
        "  cleanup: {} released, {} failed",
        outcome.cleanup.released, outcome.cleanup.failed
    )?;
    if let Some(path) = &output {
        std::fs::write(path, report.to_json_string())?;
        writeln!(&mut *out, "  result JSON: {}", path.display())?;
    }
    Ok(report.aggregate.exit_code)
}

/// Normalize a base URL for credential-scope comparison using the same
/// trailing-slash policy as `libredev_client::Client`. URL parsing also
/// normalizes default ports and host casing before the comparison.
fn normalized_base_url(raw: &str) -> Option<reqwest::Url> {
    let mut url = reqwest::Url::parse(raw).ok()?;
    let path = url.path().trim_end_matches('/').to_owned();
    url.set_path(&path);
    Some(url)
}

/// Apply the same credential-safety policy to loadtest text and JSON that the
/// outer CLI applies to verbose diagnostics. This changes presentation only:
/// the driver used the original URL/token and all measurements and verdicts
/// were already finalized by `run`.
fn redact_report(report: &mut crate::report::RunReport, token: Option<&str>) {
    if let Some(base_url) = &mut report.environment.base_url {
        *base_url = redact_text(base_url, token);
    }
    for outcome in &mut report.scenarios {
        if let Some(error) = &mut outcome.error {
            *error = redact_text(error, token);
        }
        for check in &mut outcome.checks {
            if let Some(detail) = &mut check.detail {
                *detail = redact_text(detail, token);
            }
        }
        for failure in &mut outcome.cleanup.failures {
            *failure = redact_text(failure, token);
        }
    }
}

/// Redact bearer values, credential-shaped query fields, and URL userinfo
/// passwords without echoing the input token. Kept local to the loadtest crate
/// to avoid a circular dependency on the outer CLI's helper.
fn redact_text(text: &str, token: Option<&str>) -> String {
    let mut redacted = text.to_owned();
    for secret_param in [
        "token",
        "session_token",
        "access_token",
        "refresh_token",
        "password",
        "secret",
        "api_key",
    ] {
        for separator in ['=', ':'] {
            let prefix = format!("{secret_param}{separator}");
            let mut from = 0;
            let mut replacements = Vec::new();
            while let Some(found) = redacted[from..].find(prefix.as_str()) {
                let start = from + found + prefix.len();
                let end = redacted[start..]
                    .find(['&', ' ', ',', ';'])
                    .map_or(redacted.len(), |offset| start + offset);
                replacements.push((start, end));
                from = end;
            }
            for (start, end) in replacements.into_iter().rev() {
                redacted.replace_range(start..end, "[redacted]");
            }
        }
    }
    for separator in ["bearer ", "Bearer "] {
        let mut from = 0;
        let mut replacements = Vec::new();
        while let Some(found) = redacted[from..].find(separator) {
            let start = from + found + separator.len();
            let end = redacted[start..]
                .find([' ', ',', ';'])
                .map_or(redacted.len(), |offset| start + offset);
            if start < end {
                replacements.push((start, end));
            }
            from = end.max(start);
        }
        for (start, end) in replacements.into_iter().rev() {
            redacted.replace_range(start..end, "[redacted]");
        }
    }
    if let Some(authority_end) = redacted.find("://").map(|at| at + 3)
        && let Some(authority_end) = redacted[authority_end..]
            .find(['/', '?', '#'])
            .map_or(Some(redacted.len()), |offset| Some(authority_end + offset))
        && let Some(at) = redacted[authority_end..]
            .rfind('@')
            .map(|offset| authority_end + offset)
        && let Some(colon) = redacted[authority_end..at]
            .find(':')
            .map(|offset| authority_end + offset)
        && colon + 1 < at
    {
        redacted.replace_range(colon + 1..at, "[redacted]");
    }
    // Replace the exact credential last so a short token cannot alter the
    // credential-shaped keys that the passes above need to recognize.
    if let Some(token) = token.filter(|token| !token.is_empty()) {
        redacted = redacted.replace(token, "[redacted]");
    }
    redacted
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn injected_env_prefers_canonical_then_alias_and_notices_only_the_winner() {
        let canonical = LoadtestEnv::default()
            .with("LIBREDEV_TOKEN", "canonical")
            .with("CODER_TOKEN", "legacy");
        assert_eq!(
            canonical.resolve("LIBREDEV_TOKEN"),
            ResolvedLoadtestEnv {
                value: Some("canonical".to_owned()),
                deprecation_notice: None,
            }
        );

        let alias = LoadtestEnv::default().with("CODER_TOKEN", "legacy");
        let resolved = alias.resolve("LIBREDEV_TOKEN");
        assert_eq!(resolved.value.as_deref(), Some("legacy"));
        let notice = resolved.deprecation_notice.expect("honored alias notice");
        assert_eq!(notice.matches("CODER_TOKEN is deprecated").count(), 1);
        assert!(notice.contains("LIBREDEV_TOKEN"));
        assert!(!notice.contains("legacy"));
    }

    #[test]
    fn credential_scope_comparison_normalizes_root_slash_case_and_default_ports() {
        assert_eq!(
            normalized_base_url("HTTP://EXAMPLE.COM:80/"),
            normalized_base_url("http://example.com")
        );
        assert_ne!(
            normalized_base_url("https://example.com"),
            normalized_base_url("https://other.example")
        );
        assert_eq!(normalized_base_url("not a URL"), None);
    }

    #[test]
    fn redaction_covers_tokens_query_credentials_and_url_userinfo() {
        let redacted = redact_text(
            "https://admin:hunter2@deploy.example/api?access_token=query-secret&kind=x Bearer bearer-secret",
            Some("bearer-secret"),
        );
        assert!(redacted.contains("admin:[redacted]@deploy.example"));
        assert!(redacted.contains("access_token=[redacted]"));
        assert!(redacted.contains("Bearer [redacted]"));
        for secret in ["hunter2", "query-secret", "bearer-secret"] {
            assert!(!redacted.contains(secret), "leaked {secret}: {redacted}");
        }
    }
}
