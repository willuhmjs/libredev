//! Operations commands (spec 17 sections 2.2 and 2.5): `doctor`, `support`,
//! and the health-report parsing they share with `server healthcheck`.
//!
//! Every finding cites a stable code: health codes come from the report
//! itself (`LDB01`, `LMESH01`, `LPD01`, ...) and connectivity findings cite
//! error-envelope codes (`UNAUTHENTICATED`, `UNAVAILABLE`). Codes are
//! append-only wire contract, so renderings anchor each one to its section
//! on the docs health-check page and never invent a code. Egress goes only
//! to the operator-configured deployment URL; nothing here dials a third
//! party.

use std::io::Write;
use std::path::Path;
use std::time::Duration;

use anyhow::{Result, anyhow, bail};
use libredev_common::buildinfo::BuildInfo;
use libredev_common::redact;
use libredev_config::ConfigLoader;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::cli;
use crate::client::{self, ClientError, ControlPlane};
use crate::{Context, EXIT_ERROR, EXIT_OK, render_table};

/// Docs page carrying a section per stable health code; the anchor is the
/// lowercased code (`LDB01` -> `#ldb01`).
const DOCS_HEALTH_PAGE: &str = "https://libredev.dev/admin/monitoring/health-check";

/// Docs anchor for one stable code.
#[must_use]
pub(crate) fn docs_anchor(code: &str) -> String {
    format!("{DOCS_HEALTH_PAGE}#{}", code.to_ascii_lowercase())
}

// ---------------------------------------------------------------------------
// Health report wire shape (shared with `server healthcheck`)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum HealthcheckSeverity {
    Ok,
    Warning,
    Error,
    #[serde(other)]
    Unknown,
}

impl HealthcheckSeverity {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Warning => "warning",
            Self::Error => "error",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Deserialize)]
pub(crate) struct HealthcheckReport {
    #[serde(rename = "time")]
    pub(crate) _time: String,
    pub(crate) severity: HealthcheckSeverity,
    pub(crate) server_version: String,
    pub(crate) sections: Vec<HealthcheckSection>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct HealthcheckSection {
    pub(crate) section: String,
    pub(crate) severity: HealthcheckSeverity,
    #[serde(default)]
    pub(crate) error: Option<String>,
    #[serde(default)]
    pub(crate) warnings: Vec<HealthcheckMessage>,
    #[serde(flatten)]
    pub(crate) detail: Value,
}

#[derive(Debug, Deserialize)]
pub(crate) struct HealthcheckMessage {
    pub(crate) code: String,
    pub(crate) message: String,
}

/// GET and parse the sectioned health report against `ctx`'s URL.
pub(crate) async fn fetch_health(
    cp: &dyn ControlPlane,
    ctx: &Context,
) -> Result<HealthcheckReport> {
    let body = client::remote(cp, ctx, "GET", "/api/v1/health", None).await?;
    let report: HealthcheckReport = serde_json::from_value(body)
        .map_err(|error| anyhow!("malformed /api/v1/health response: {error}"))?;
    Ok(report)
}

/// Cross-check the report against itself and derive `(ready, worst, issues)`.
///
/// # Errors
///
/// Any internally contradictory report (declared severity not the worst
/// section, an ok section carrying errors, a missing or duplicate database
/// section, non-boolean `reachable`) is refused as malformed rather than
/// trusted.
pub(crate) fn assess_healthcheck(
    report: &HealthcheckReport,
) -> Result<(bool, HealthcheckSeverity, Vec<String>)> {
    let mut worst = HealthcheckSeverity::Ok;
    let mut issues = Vec::new();
    let mut database_seen = false;
    let mut database_reachable = false;

    for section in &report.sections {
        if section.section == "database" {
            if database_seen {
                bail!("malformed /api/v1/health response: duplicate database section");
            }
            database_seen = true;
            database_reachable = section
                .detail
                .get("reachable")
                .and_then(Value::as_bool)
                .ok_or_else(|| {
                    anyhow!("malformed /api/v1/health response: database reachable must be boolean")
                })?;
        }
        if section.severity == HealthcheckSeverity::Ok
            && (section.error.is_some() || !section.warnings.is_empty())
        {
            bail!(
                "malformed /api/v1/health response: {} section is ok but contains errors or warnings",
                section.section
            );
        }

        worst = worst.max(section.severity);
        if let Some(error) = &section.error {
            issues.push(format!("{}: {error}", section.section));
        }
        for warning in &section.warnings {
            issues.push(format!(
                "{} {}: {}",
                section.section, warning.code, warning.message
            ));
        }
        if matches!(
            section.severity,
            HealthcheckSeverity::Error | HealthcheckSeverity::Unknown
        ) && section.error.is_none()
            && section.warnings.is_empty()
        {
            issues.push(format!(
                "{}: severity {}",
                section.section,
                section.severity.as_str()
            ));
        }
    }

    if !database_seen {
        bail!("malformed /api/v1/health response: missing database section");
    }
    if worst != report.severity {
        bail!("malformed /api/v1/health response: declared severity does not match its sections");
    }

    let ready = database_reachable
        && !matches!(
            worst,
            HealthcheckSeverity::Error | HealthcheckSeverity::Unknown
        )
        && report
            .sections
            .iter()
            .all(|section| section.error.is_none());
    if !database_reachable {
        issues.push("database: reachable is false".to_owned());
    }
    Ok((ready, worst, issues))
}

// ---------------------------------------------------------------------------
// doctor
// ---------------------------------------------------------------------------

/// One rendered doctor finding.
#[derive(Debug)]
struct Check {
    name: String,
    status: &'static str,
    detail: String,
    codes: Vec<String>,
}

impl Check {
    fn ok(name: impl Into<String>, detail: String) -> Self {
        Self {
            name: name.into(),
            status: "ok",
            detail,
            codes: Vec::new(),
        }
    }

    fn warning(name: impl Into<String>, detail: impl Into<String>, codes: &[&str]) -> Self {
        Self::build(name, "warning", detail, codes)
    }

    fn error(name: impl Into<String>, detail: impl Into<String>, codes: &[&str]) -> Self {
        Self::build(name, "error", detail, codes)
    }

    fn build(
        name: impl Into<String>,
        status: &'static str,
        detail: impl Into<String>,
        codes: &[&str],
    ) -> Self {
        Self {
            name: name.into(),
            status,
            detail: detail.into(),
            codes: codes.iter().map(|code| (*code).to_owned()).collect(),
        }
    }

    fn into_value(self) -> Value {
        // Docs anchors exist only for the health code table (every stable
        // health code starts with `L` and ends in digits). Error-envelope
        // codes (`UNAUTHENTICATED`, `UNAVAILABLE`) are cited by name; they
        // have no per-code docs section, so no anchor is invented for them.
        let docs = self
            .codes
            .iter()
            .filter(|code| {
                code.starts_with('L') && code.chars().last().is_some_and(|c| c.is_ascii_digit())
            })
            .map(|code| docs_anchor(code))
            .collect::<Vec<_>>();
        json!({
            "check": self.name,
            "status": self.status,
            "detail": self.detail,
            "codes": self.codes,
            "docs": docs,
        })
    }
}

/// `libredev doctor`: session, build-info, and health checks against the
/// configured deployment, each finding anchored to its stable code.
///
/// Exit codes follow the catalog: 0 when every check is ok or a warning,
/// 1 when any check fails. With no deployment URL configured the command
/// answers from local state only and sends no request.
pub(crate) async fn doctor(
    cp: &dyn ControlPlane,
    ctx: &Context,
    output: cli::OutputFormat,
    out: &mut dyn Write,
) -> Result<i32> {
    let mut checks: Vec<Check> = Vec::new();

    match (&ctx.url, &ctx.token) {
        (Some(url), Some(_)) => {
            checks.push(Check::ok(
                "session",
                format!("deployment {url} with a token"),
            ));
        }
        (Some(url), None) => checks.push(Check::warning(
            "session",
            format!("deployment {url} without a token: authenticated checks will fail"),
            &["UNAUTHENTICATED"],
        )),
        (None, _) => checks.push(Check::error(
            "session",
            "no deployment URL: pass --url, set LIBREDEV_URL, or run `libredev login`",
            &["UNAUTHENTICATED"],
        )),
    }

    if ctx.url.is_some() {
        match cp.get(ctx, "/api/v1/buildinfo").await {
            Ok(info) => {
                let version = info
                    .get("version")
                    .and_then(Value::as_str)
                    .unwrap_or("unknown");
                checks.push(Check::ok("build-info", format!("server version {version}")));
            }
            Err(ClientError::Api {
                status: 401 | 403,
                message,
            }) => checks.push(Check::error(
                "build-info",
                format!("server refused the session token: {message}"),
                &["UNAUTHENTICATED"],
            )),
            Err(error) => checks.push(Check::error(
                "build-info",
                format!("{error}"),
                &["UNAVAILABLE"],
            )),
        }
        checks.extend(health_checks(cp, ctx).await);
    }

    let healthy = !checks.iter().any(|check| check.status == "error");
    let rows: Vec<Value> = checks.into_iter().map(Check::into_value).collect();
    match output {
        cli::OutputFormat::Json => {
            let value = json!({ "healthy": healthy, "checks": rows });
            writeln!(out, "{}", serde_json::to_string_pretty(&value)?)?;
        }
        cli::OutputFormat::Table => {
            write!(out, "{}", render_table(&Value::Array(rows), &[])?)?;
        }
    }
    Ok(if healthy { EXIT_OK } else { EXIT_ERROR })
}

/// Health checks: one ok line when every section is ok, else one finding
/// per degraded section citing the stable codes the server reported.
async fn health_checks(cp: &dyn ControlPlane, ctx: &Context) -> Vec<Check> {
    let report = match fetch_health(cp, ctx).await {
        Ok(report) => report,
        Err(error) => {
            return vec![Check::error(
                "health",
                format!("{error:#}"),
                &["UNAVAILABLE"],
            )];
        }
    };
    if let Err(error) = assess_healthcheck(&report) {
        return vec![Check::error(
            "health",
            format!("{error:#}"),
            &["UNAVAILABLE"],
        )];
    }
    let mut checks = Vec::new();
    for section in &report.sections {
        if section.severity == HealthcheckSeverity::Ok {
            continue;
        }
        let codes: Vec<&str> = section.warnings.iter().map(|w| w.code.as_str()).collect();
        let detail = section
            .error
            .clone()
            .or_else(|| {
                section
                    .warnings
                    .first()
                    .map(|w| format!("{}: {}", w.code, w.message))
            })
            .unwrap_or_else(|| format!("severity {}", section.severity.as_str()));
        checks.push(Check::build(
            format!("health:{}", section.section),
            if section.severity == HealthcheckSeverity::Warning {
                "warning"
            } else {
                "error"
            },
            detail,
            &codes,
        ));
    }
    if checks.is_empty() {
        checks.push(Check::ok(
            "health",
            format!("server {} reports all sections ok", report.server_version),
        ));
    }
    checks
}

// ---------------------------------------------------------------------------
// support
// ---------------------------------------------------------------------------

/// Probe one endpoint for the bundle: the body on success, an `error`
/// envelope otherwise. Both branches are safe to serialize: `ClientError`
/// Display carries the URL and status, never the token.
async fn probe_json(cp: &dyn ControlPlane, ctx: &Context, path: &str) -> Value {
    const MAX_BYTES: usize = 1024 * 1024;
    const TIMEOUT: Duration = Duration::from_secs(10);
    match tokio::time::timeout(TIMEOUT, cp.get_bytes(ctx, path, MAX_BYTES, TIMEOUT)).await {
        Ok(Ok(bytes)) if bytes.is_empty() => Value::Null,
        Ok(Ok(bytes)) => serde_json::from_slice(&bytes)
            .unwrap_or_else(|error| json!({ "error": format!("invalid JSON response: {error}") })),
        Ok(Err(error)) => json!({ "error": error.to_string() }),
        Err(_) => json!({ "error": format!("request timed out after {}s", TIMEOUT.as_secs()) }),
    }
}

/// `libredev support`: print a redacted troubleshooting bundle. The bundle
/// is JSON by construction; `-o table` prints a human summary of what the
/// bundle contains. Nothing leaves the machine except two GETs against the
/// operator-configured deployment URL, and the session token value is never
/// read into the bundle.
pub(crate) async fn support(
    cp: &dyn ControlPlane,
    ctx: &Context,
    args: &cli::SupportArgs,
    output: cli::OutputFormat,
    out: &mut dyn Write,
) -> Result<i32> {
    let build = BuildInfo::current();
    let mut server = serde_json::Map::new();
    if let Some(url) = &ctx.url {
        server.insert("url".to_owned(), json!(url.as_str()));
        server.insert(
            "buildinfo".to_owned(),
            probe_json(cp, ctx, "/api/v1/buildinfo").await,
        );
        server.insert(
            "health".to_owned(),
            probe_json(cp, ctx, "/api/v1/health").await,
        );
    } else {
        server.insert(
            "error".to_owned(),
            json!("no deployment URL: pass --url, set LIBREDEV_URL, or run `libredev login`"),
        );
    }

    let config = match &args.server_config {
        Some(path) => match support_config_loader(path).resolve_validated() {
            Ok(resolved) => {
                let provenance: Vec<Value> = resolved
                    .options
                    .iter()
                    .map(|(flag, provenance)| {
                        json!({
                            "flag": flag,
                            "source": serde_json::to_value(provenance.source)
                                .unwrap_or(Value::Null),
                            "origin": provenance.origin,
                        })
                    })
                    .collect();
                let toml = resolved.config.to_toml_string().map_or_else(
                    |error| json!({ "config_error": error.to_string() }),
                    |text| {
                        // Layer one: the engine masks secret fields as
                        // `***`; scrub_text runs anyway so a value that
                        // slipped the mask cannot reach the bundle.
                        json!(redact::scrub_text(&text))
                    },
                );
                json!({
                    "path": path.display().to_string(),
                    "provenance": provenance,
                    "resolved": toml,
                    "compatibility_warnings": resolved
                        .warnings
                        .iter()
                        .map(ToString::to_string)
                        .collect::<Vec<_>>(),
                })
            }
            Err(error) => json!({
                "path": path.display().to_string(),
                "error": error.to_string(),
            }),
        },
        None => json!({
            "included": false,
            "note": "run support on the server host with --server-config <PATH> to include resolved configuration provenance (secret fields masked)",
        }),
    };

    let bundle = json!({
        "notice": "This bundle is redacted on purpose: secret-named fields and secret-shaped values are masked, and no session token is ever included.",
        "cli": {
            "version": build.version,
            "commit": build.commit,
            "build_time": build.build_time,
            "dirty": build.dirty,
            "target_os": build.target_os,
            "target_arch": build.target_arch,
            "agent_api_version": build.agent_api_version,
            "provisioner_api_version": build.provisioner_api_version,
        },
        "server": Value::Object(server),
        "config": config,
        "logs": {
            "note": "Recent logs are not collected automatically; the process owner captures them.",
            "guidance": [
                "capture the server's stderr, for example `journalctl -u libredev --since \"-30m\"` or `docker logs --tail 500 libredev`",
                "attach this bundle plus that log window to the support request",
                "never paste session tokens, personal api keys, or secret keys into the request; this bundle contains none",
            ],
        },
    });

    // Layer two: the common redactor over the whole bundle, so a secret
    // arriving from the server (a health detail quoting a credential, say)
    // is masked before it reaches stdout.
    let bundle = redact::redacted_json(&bundle);

    match output {
        cli::OutputFormat::Json => {
            writeln!(out, "{}", serde_json::to_string_pretty(&bundle)?)?;
        }
        cli::OutputFormat::Table => {
            writeln!(
                out,
                "support bundle (re-run with -o json for the full document)"
            )?;
            let target_os = bundle["cli"]["target_os"].as_str().unwrap_or("unknown");
            let target_arch = bundle["cli"]["target_arch"].as_str().unwrap_or("unknown");
            writeln!(
                out,
                "cli: libredev {} ({target_os}/{target_arch})",
                build.version
            )?;
            let server = bundle.get("server").and_then(Value::as_object);
            if let Some(server) = server.filter(|server| server.contains_key("url")) {
                let url = server.get("url").and_then(Value::as_str).unwrap_or("?");
                let probe_status = |key: &str| {
                    if server
                        .get(key)
                        .is_some_and(|value| value.get("error").is_some())
                    {
                        "error"
                    } else {
                        "ok"
                    }
                };
                writeln!(
                    out,
                    "server: {url} (buildinfo: {}, health: {})",
                    probe_status("buildinfo"),
                    probe_status("health")
                )?;
            } else {
                writeln!(out, "server: not configured (no deployment URL)")?;
            }
            let config = bundle.get("config").and_then(Value::as_object);
            if config.is_some_and(|config| config.contains_key("provenance")) {
                let count = config
                    .and_then(|config| config.get("provenance"))
                    .and_then(Value::as_array)
                    .map_or(0, Vec::len);
                writeln!(
                    out,
                    "config: provenance for {count} options, secrets masked"
                )?;
            } else if config.is_some_and(|config| config.contains_key("error")) {
                let reason = config
                    .and_then(|config| config.get("error"))
                    .and_then(Value::as_str)
                    .unwrap_or("unknown");
                writeln!(out, "config: unreadable ({reason})")?;
            } else {
                writeln!(out, "config: not included (pass --server-config)")?;
            }
            writeln!(out, "logs: capture guidance included")?;
        }
    }
    Ok(EXIT_OK)
}

/// Config loader for `support --server-config`: the file layer only, so
/// ambient environment values never enter the bundle's scope.
fn support_config_loader(path: &Path) -> ConfigLoader {
    ConfigLoader::new().config_path(path.to_path_buf())
}
