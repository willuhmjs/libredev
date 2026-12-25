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
use libredev_db::SupportBundleMetadata;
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

// ---------------------------------------------------------------------------
// Runtime PostgreSQL authentication metadata (gate 100)
// ---------------------------------------------------------------------------

/// The existing authenticated, secret-safe deployment-config view: the
/// reviewed additive transport for the server's runtime PostgreSQL
/// authentication metadata (`reports/rds-production-metadata-integration.md`
/// records why this route — not `/buildinfo`, which is unauthenticated —
/// carries the value).
const POSTGRES_METADATA_PATH: &str = "/api/v1/deployment/config";

/// Resolve the credential-free runtime [`SupportBundleMetadata`] from the
/// server's authenticated deployment-config transport. This is runtime
/// connector metadata projected by the server's own composition boundary;
/// local CLI configuration is never consulted or substituted for it.
///
/// Every failure path — no deployment URL, transport error or authorization
/// denial, non-JSON body, and any malformed or unknown metadata — answers
/// `None` without retaining or echoing any response text, so a denial here
/// can never enter the document's probe-error scan or a token-bearing server
/// string cannot reach any output. The caller renders the honest closed
/// `unavailable` projection instead.
pub(crate) async fn postgres_authentication_metadata(
    cp: &dyn ControlPlane,
    ctx: &Context,
) -> Option<SupportBundleMetadata> {
    if ctx.url.is_none() {
        return None;
    }
    const MAX_BYTES: usize = 1024 * 1024;
    const TIMEOUT: Duration = Duration::from_secs(10);
    let bytes = tokio::time::timeout(
        TIMEOUT,
        cp.get_bytes(ctx, POSTGRES_METADATA_PATH, MAX_BYTES, TIMEOUT),
    )
    .await
    .ok()?
    .ok()?;
    if bytes.is_empty() {
        return None;
    }
    let document = serde_json::from_slice::<Value>(&bytes).ok()?;
    project_postgres_metadata(&document)
}

/// Closed projection of the allow-listed server options: only the exact mode
/// strings `password` / `awsiamrds` and an unsigned-integer window are read,
/// from the `config` map only. Unknown mode text is refused without being
/// echoed (it could be credential-shaped or token-bearing), and nothing else
/// in the response — including the redacted `postgres.url` entry — is ever
/// copied. This mirrors the archive/netcheck projection semantics exactly so
/// the legacy renderer carries identical semantics.
fn project_postgres_metadata(document: &Value) -> Option<SupportBundleMetadata> {
    let config = document.get("config")?.as_object()?;
    let authentication_mode = match config.get("postgres.authentication_mode")?.as_str()? {
        "password" => "password",
        "awsiamrds" => "awsiamrds",
        _ => return None,
    };
    let refresh_before_seconds = config.get("postgres.refresh_before_seconds")?.as_u64()?;
    Some(SupportBundleMetadata {
        authentication_mode,
        refresh_before_seconds,
    })
}

/// Project only the two closed boolean flags into support output. In
/// particular, do not copy an arbitrary server-provided experiment object:
/// support bundles must remain a small, credential-free diagnostic projection.
fn support_experiments(buildinfo: &Value) -> Option<Value> {
    let experiments = buildinfo.get("experiments")?.as_object()?;
    Some(json!({
        "fleet_build_updates": experiments.get("fleet_build_updates")?.as_bool()?,
        "fleet_notifications": experiments.get("fleet_notifications")?.as_bool()?,
    }))
}

/// `libredev support`: print a redacted troubleshooting bundle. The bundle
/// is JSON by construction; `-o table` prints a human summary of what the
/// bundle contains. Nothing leaves the machine except three GETs against the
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
        let buildinfo = probe_json(cp, ctx, "/api/v1/buildinfo").await;
        if let Some(experiments) = support_experiments(&buildinfo) {
            server.insert("experiments".to_owned(), experiments);
        }
        server.insert("buildinfo".to_owned(), buildinfo);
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
    // Additive runtime PostgreSQL authentication projection (gate 100): the
    // same closed object shape and the same unavailable semantics the
    // archive and netcheck render. The resolver discards every failure
    // without echoing it, so this probe can never surface a denial envelope
    // or credential-shaped server text the way the raw probe entries can.
    let postgres_metadata = postgres_authentication_metadata(cp, ctx).await;
    server.insert(
        "postgres_authentication".to_owned(),
        crate::support_bundle::postgres_authentication_projection(postgres_metadata.as_ref()),
    );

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

#[cfg(test)]
mod static_experiment_tests {
    use super::*;

    #[test]
    fn support_experiment_projection_is_fixed_and_redacted() {
        let buildinfo = json!({
            "experiments": {
                "fleet_build_updates": false,
                "fleet_notifications": true,
                "token": "ldv_at_secret_must_not_be_copied"
            },
            "token": "ldv_at_secret_must_not_be_copied"
        });
        let projected = support_experiments(&buildinfo).expect("closed projection");
        assert_eq!(
            projected,
            json!({"fleet_build_updates": false, "fleet_notifications": true})
        );
        let bundle = redact::redacted_json(&json!({
            "server": {"buildinfo": buildinfo, "experiments": projected.clone()}
        }));
        assert!(!bundle.to_string().contains("must_not_be_copied"));
        assert_eq!(bundle["server"]["experiments"], projected);
    }

    #[test]
    fn malformed_or_incomplete_experiment_projection_is_not_invented() {
        assert!(support_experiments(&json!({})).is_none());
        assert!(support_experiments(&json!({"experiments": {
            "fleet_build_updates": false
        }})).is_none());
        assert!(support_experiments(&json!({"experiments": {
            "fleet_build_updates": "false",
            "fleet_notifications": true
        }})).is_none());
    }
}

#[cfg(test)]
mod postgres_metadata_tests {
    use super::*;
    use std::sync::Mutex;

    fn context(dir: &std::path::Path, url: Option<&str>) -> Context {
        Context {
            url: url.map(|url| url::Url::parse(url).expect("url")),
            token: Some("secret-token".to_owned()),
            token_from_store: false,
            stored_token_url: None,
            refused_stored_token: None,
            organization: None,
            headers: Vec::new(),
            proxy_headers: Vec::new(),
            header_command: None,
            global_config_dir: dir.to_owned(),
            store: crate::session::SessionStore::new(dir),
            verbose: 0,
            no_open: false,
            force_tty: false,
            client_tls: None,
        }
    }

    /// The reviewed transport's answer for one test. The denial is stored
    /// closed and rebuilt per call because `ClientError` is not `Clone`.
    enum Served {
        Document(Value),
        Denied,
    }

    impl Served {
        fn answer(&self) -> std::result::Result<Value, ClientError> {
            match self {
                Served::Document(document) => Ok(document.clone()),
                Served::Denied => Err(ClientError::Api {
                    status: 403,
                    message: "deployment configuration is not authorized".to_owned(),
                }),
            }
        }
    }

    struct FakeControlPlane {
        deployment_config: Served,
        requested: Mutex<Vec<String>>,
    }

    impl FakeControlPlane {
        fn serving(deployment_config: Value) -> Self {
            Self {
                deployment_config: Served::Document(deployment_config),
                requested: Mutex::new(Vec::new()),
            }
        }

        fn denied() -> Self {
            Self {
                deployment_config: Served::Denied,
                requested: Mutex::new(Vec::new()),
            }
        }

        fn paths(&self) -> Vec<String> {
            self.requested.lock().expect("lock").clone()
        }
    }

    #[async_trait::async_trait]
    impl ControlPlane for FakeControlPlane {
        async fn send(
            &self,
            _ctx: &Context,
            _method: &str,
            path: &str,
            _body: Option<Value>,
        ) -> std::result::Result<Value, ClientError> {
            self.requested
                .lock()
                .expect("lock")
                .push(path.to_owned());
            match path {
                "/api/v1/buildinfo" => Ok(json!({
                    "version": "0.1.0",
                    "experiments": {
                        "fleet_build_updates": false,
                        "fleet_notifications": true
                    }
                })),
                "/api/v1/health" => Ok(json!({"version": "0.1.0"})),
                "/api/v1/deployment/config" => self.deployment_config.answer(),
                other => Err(ClientError::Unsupported(format!("unexpected {other}"))),
            }
        }
    }

    fn served_document(mode: Value, seconds: Value) -> Value {
        json!({
            "read_only": true,
            "config": {
                "postgres.authentication_mode": mode,
                "postgres.refresh_before_seconds": seconds,
                "postgres.url": Value::Null,
            },
            "options": [],
        })
    }

    fn assert_closed_projection(value: &Value) {
        match value {
            Value::Object(map) => {
                for (key, child) in map {
                    let key = key.to_ascii_lowercase();
                    for forbidden in [
                        "token",
                        "request",
                        "signer",
                        "factory",
                        "url",
                        "credential",
                        "password",
                    ] {
                        assert!(!key.contains(forbidden), "forbidden key {key}");
                    }
                    assert_closed_projection(child);
                }
            }
            Value::Array(rows) => {
                for row in rows {
                    assert_closed_projection(row);
                }
            }
            Value::String(text) => {
                let text = text.to_ascii_lowercase();
                for forbidden in [
                    "token",
                    "request",
                    "signer",
                    "factory",
                    "url",
                    "credential",
                    "postgres://",
                    "postgresql://",
                    "password",
                    "ldv_at_",
                    "hostile",
                    "secret",
                ] {
                    assert!(!text.contains(forbidden), "forbidden value {text}");
                }
            }
            _ => {}
        }
    }

    #[tokio::test]
    async fn resolver_projects_closed_metadata_from_the_reviewed_transport() {
        let dir = tempfile::tempdir().expect("tempdir");
        let ctx = context(dir.path(), Some("https://example.test"));
        let cp = FakeControlPlane::serving(served_document(
            json!("awsiamrds"),
            json!(45),
        ));
        let metadata = postgres_authentication_metadata(&cp, &ctx)
            .await
            .expect("closed metadata");
        assert_eq!(
            metadata,
            SupportBundleMetadata {
                authentication_mode: "awsiamrds",
                refresh_before_seconds: 45,
            }
        );
        assert_eq!(
            cp.paths(),
            vec!["/api/v1/deployment/config".to_owned()],
            "the resolver reads only the reviewed transport"
        );
    }

    #[tokio::test]
    async fn resolver_refuses_malformed_input_without_echoing_anything() {
        let dir = tempfile::tempdir().expect("tempdir");
        let ctx = context(dir.path(), Some("https://example.test"));
        for document in [
            // Unknown/credential-shaped mode text: refused, never echoed.
            served_document(json!("postgresql://user:hostile-secret@db.internal"), json!(30)),
            // Non-string or missing mode.
            served_document(json!(42), json!(30)),
            served_document(Value::Null, json!(30)),
            // Window must be an unsigned integer; strings, fractions, and
            // negatives are not converted into a number or a default.
            served_document(json!("password"), json!("30")),
            served_document(json!("password"), json!(-5)),
            served_document(json!("password"), json!(1.5)),
            // Missing parts of the reviewed shape.
            json!({"read_only": true, "config": {}}),
            json!({"read_only": true}),
            json!([]),
            Value::Null,
        ] {
            let cp = FakeControlPlane::serving(document);
            assert!(
                postgres_authentication_metadata(&cp, &ctx)
                    .await
                    .is_none(),
                "malformed metadata must answer None"
            );
        }
        // A transport denial answers `None` without retaining the envelope.
        let cp = FakeControlPlane::denied();
        assert!(
            postgres_authentication_metadata(&cp, &ctx)
                .await
                .is_none()
        );
    }

    #[tokio::test]
    async fn resolver_probes_nothing_without_a_deployment_url() {
        let dir = tempfile::tempdir().expect("tempdir");
        let ctx = context(dir.path(), None);
        let cp = FakeControlPlane::serving(served_document(json!("awsiamrds"), json!(45)));
        assert!(postgres_authentication_metadata(&cp, &ctx).await.is_none());
        assert!(cp.paths().is_empty(), "no request without a URL");
    }

    fn support_args(output: cli::OutputFormat) -> cli::SupportArgs {
        cli::SupportArgs {
            workspace: None,
            agent: None,
            server_config: None,
            output_file: None,
            output,
        }
    }

    #[tokio::test]
    async fn support_document_carries_the_closed_projection_with_parity() {
        let dir = tempfile::tempdir().expect("tempdir");
        let ctx = context(dir.path(), Some("https://example.test"));
        let cp = FakeControlPlane::serving(served_document(json!("awsiamrds"), json!(45)));
        let mut out = Vec::new();
        let code = support(&cp, &ctx, &support_args(cli::OutputFormat::Json), &mut out)
            .await
            .expect("legacy support document");
        assert_eq!(code, EXIT_OK);
        let bundle: Value = serde_json::from_slice(&out).expect("bundle JSON");
        let expected = json!({
            "status": "available",
            "authentication_mode": "awsiamrds",
            "refresh_before_seconds": 45
        });
        assert_eq!(bundle["server"]["postgres_authentication"], expected);
        // Byte-for-byte parity with the archive/netcheck gate-99 projection.
        assert_eq!(
            bundle["server"]["postgres_authentication"],
            crate::support_bundle::postgres_authentication_projection(Some(
                &SupportBundleMetadata {
                    authentication_mode: "awsiamrds",
                    refresh_before_seconds: 45,
                }
            ))
        );
        assert_closed_projection(&bundle["server"]["postgres_authentication"]);
        // The gate-84 experiment entries are untouched by the additive field.
        assert_eq!(
            bundle["server"]["experiments"],
            json!({"fleet_build_updates": false, "fleet_notifications": true})
        );
    }

    #[tokio::test]
    async fn support_document_password_projection_uses_the_actual_window() {
        let dir = tempfile::tempdir().expect("tempdir");
        let ctx = context(dir.path(), Some("https://example.test"));
        let cp = FakeControlPlane::serving(served_document(json!("password"), json!(12)));
        let mut out = Vec::new();
        support(&cp, &ctx, &support_args(cli::OutputFormat::Json), &mut out)
            .await
            .expect("legacy support document");
        let bundle: Value = serde_json::from_slice(&out).expect("bundle JSON");
        assert_eq!(
            bundle["server"]["postgres_authentication"],
            json!({
                "status": "available",
                "authentication_mode": "password",
                "refresh_before_seconds": 12
            })
        );
    }

    #[tokio::test]
    async fn support_document_denied_or_hostile_metadata_stays_honest() {
        let dir = tempfile::tempdir().expect("tempdir");
        let ctx = context(dir.path(), Some("https://example.test"));
        for cp in [
            FakeControlPlane::denied(),
            FakeControlPlane::serving(served_document(
                json!("postgresql://user:hostile-secret@db.internal"),
                json!(30),
            )),
        ] {
            let mut out = Vec::new();
            let code = support(&cp, &ctx, &support_args(cli::OutputFormat::Json), &mut out)
                .await
                .expect("an unavailable projection is honest, not an error");
            assert_eq!(code, EXIT_OK);
            let bundle: Value = serde_json::from_slice(&out).expect("bundle JSON");
            let projection = &bundle["server"]["postgres_authentication"];
            assert_eq!(projection["status"], "unavailable");
            assert!(projection.get("authentication_mode").is_none());
            assert!(projection.get("refresh_before_seconds").is_none());
            let rendered = projection.to_string().to_ascii_lowercase();
            assert!(!rendered.contains("password"), "synthetic mode: {rendered}");
            assert!(!rendered.contains("hostile"), "echoed mode text: {rendered}");
            assert!(!rendered.contains("secret"), "echoed credential: {rendered}");
            assert_closed_projection(projection);
            // A denial on this additive probe must never enter the raw
            // probe-error envelopes the document carries elsewhere.
            let document = bundle.to_string().to_ascii_lowercase();
            assert!(!document.contains("hostile"), "document echoed mode text");
        }
    }

    #[tokio::test]
    async fn support_document_without_a_url_projects_unavailable_without_probing() {
        let dir = tempfile::tempdir().expect("tempdir");
        let ctx = context(dir.path(), None);
        let cp = FakeControlPlane::serving(served_document(json!("awsiamrds"), json!(45)));
        let mut out = Vec::new();
        let code = support(&cp, &ctx, &support_args(cli::OutputFormat::Json), &mut out)
            .await
            .expect("offline document");
        assert_eq!(code, EXIT_OK);
        let bundle: Value = serde_json::from_slice(&out).expect("bundle JSON");
        let projection = &bundle["server"]["postgres_authentication"];
        assert_eq!(projection["status"], "unavailable");
        assert!(projection.get("authentication_mode").is_none());
        assert!(cp.paths().is_empty(), "no probe without a URL");
    }
}
