//! Bounded, redacted ZIP support bundles.
//!
//! The original `support` document is still the no-argument JSON/table path.
//! Supplying a workspace, agent, or `--output-file` opts into a full archive.
//! Collection is deliberately best-effort for missing or unavailable sections:
//! one such failure is recorded in the archive rather than preventing the rest
//! of the bundle from being written. Authentication/authorization denials are
//! fatal instead, so a denied read never produces a misleading bundle. Every
//! response and every archive entry has a byte ceiling.

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context as _, Result, anyhow, bail};
use libredev_common::redact;
use libredev_db::SupportBundleMetadata;
use serde_json::{Value, json};

use crate::agentresolve::{self, AgentCandidate};
use crate::cli::{self, OutputFormat};
use crate::client::ControlPlane;
use crate::{Context, EXIT_OK, operations};

const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_RESPONSE_BYTES: usize = 1024 * 1024;
const ARCHIVE_MAX_BYTES: usize = 8 * 1024 * 1024;
const ARCHIVE_MANIFEST_RESERVE: usize = 64 * 1024;
// Stored ZIP headers, names, and the central directory are bounded separately
// from payload bytes. With the entry/name limits below this reserve is ample.
const ARCHIVE_ZIP_OVERHEAD_RESERVE: usize = 256 * 1024;
const MAX_ARCHIVE_NAME_BYTES: usize = 512;
const ARCHIVE_MAX_ENTRIES: usize = 128;
const ARCHIVE_MAX_ENTRY_BYTES: usize = 1024 * 1024;
const MAX_WORKSPACES: usize = 10;
const MAX_LOG_PAGES: usize = 4;
const MAX_SOURCE_FILES: usize = 64;
const MAX_ISSUES: usize = 64;
const AGENT_SPECIFY_HINT: &str =
    "pass --agent with an agent name or id (dev container children included)";
const POSTGRES_AUTHENTICATION_UNAVAILABLE: &str =
    "runtime PostgreSQL authentication metadata is unavailable to the CLI collector; no authentication mode or refresh window was inferred";

fn postgres_authentication_mode_is_known(mode: &str) -> bool {
    matches!(mode, "password" | "awsiamrds")
}

/// Project only the credential-free RDS support metadata. The CLI does not own
/// the server's runtime connector, so its production caller passes `None` and
/// records an honest unavailable state instead of inferring a mode or refresh
/// default. The internal metadata parameter keeps the closed projection
/// testable without introducing a new server route. Unknown mode strings are
/// rejected without echoing them: the field is public and could otherwise be
/// accidentally populated with credential-shaped text.
#[must_use]
pub(crate) fn postgres_authentication_projection(
    metadata: Option<&SupportBundleMetadata>,
) -> Value {
    match metadata {
        Some(metadata) if postgres_authentication_mode_is_known(metadata.authentication_mode) => {
            json!({
                "status": "available",
                "authentication_mode": metadata.authentication_mode,
                "refresh_before_seconds": metadata.refresh_before_seconds,
            })
        }
        _ => json!({
            "status": "unavailable",
            "note": POSTGRES_AUTHENTICATION_UNAVAILABLE,
        }),
    }
}

/// Whether this invocation should produce an archive rather than the legacy
/// basic document on stdout.
#[must_use]
pub(crate) fn wants_archive(args: &cli::SupportArgs) -> bool {
    args.workspace.is_some() || args.output_file.is_some()
}

/// Run the full-bundle path. The basic document is generated through the
/// existing support renderer so its offline behavior and redaction stay
/// identical; the additional sections are added independently below.
pub(crate) async fn run(
    cp: &dyn ControlPlane,
    ctx: &Context,
    args: &cli::SupportArgs,
    output: OutputFormat,
    out: &mut dyn std::io::Write,
) -> Result<i32> {
    // Gate 100 (`reports/rds-production-metadata-integration.md`): runtime
    // metadata arrives credential-free over the server's authenticated
    // deployment-config transport. A missing, denied, or malformed read
    // resolves to `None` without echoing anything, so the projection below
    // still records the honest unavailable state rather than an invented
    // mode or refresh default. `run_with_metadata` remains the internal
    // test seam, not a public API.
    let metadata = operations::postgres_authentication_metadata(cp, ctx).await;
    run_with_metadata(cp, ctx, args, output, out, metadata.as_ref()).await
}

async fn run_with_metadata(
    cp: &dyn ControlPlane,
    ctx: &Context,
    args: &cli::SupportArgs,
    output: OutputFormat,
    out: &mut dyn std::io::Write,
    metadata: Option<&SupportBundleMetadata>,
) -> Result<i32> {
    if args.agent.is_some() && args.workspace.is_none() {
        bail!("support --agent requires a workspace argument");
    }

    let mut basic_bytes = Vec::new();
    operations::support(cp, ctx, args, OutputFormat::Json, &mut basic_bytes).await?;
    let mut basic: Value = serde_json::from_slice(&basic_bytes)
        .map_err(|error| anyhow!("internal support document was not JSON: {error}"))?;
    // The legacy basic renderer deliberately records probe errors in its
    // document. For a full archive, an authentication/authorization denial is
    // different: propagate it before any ZIP or summary can be written.
    if let Some(error) = find_authorization_denial(&basic) {
        bail!("support bundle read was denied: {}", redact::scrub_text(&error));
    }
    sanitize_environment_fields(&mut basic);

    let postgres_metadata_available = metadata.is_some_and(|metadata| {
        postgres_authentication_mode_is_known(metadata.authentication_mode)
    });
    let postgres_authentication = postgres_authentication_projection(metadata);
    let postgres_projection_attached = match basic
        .get_mut("server")
        .and_then(Value::as_object_mut)
    {
        Some(server) => {
            server.insert(
                "postgres_authentication".to_owned(),
                postgres_authentication.clone(),
            );
            true
        }
        None => false,
    };

    let mut bundle = BundleBuilder::new(ARCHIVE_MAX_BYTES, ARCHIVE_MAX_ENTRIES);
    bundle.set_postgres_authentication(postgres_authentication);
    if !postgres_metadata_available {
        bundle.issue("postgres_authentication", POSTGRES_AUTHENTICATION_UNAVAILABLE);
    }
    if !postgres_projection_attached {
        bundle.issue(
            "postgres_authentication",
            "server support document is unavailable; metadata projection could not be attached",
        );
    }
    for (entry, key) in [
        ("cli.json", "cli"),
        ("server.json", "server"),
        ("config.json", "config"),
        ("logs.json", "logs"),
    ] {
        if let Some(value) = basic.get(key) {
            bundle.add_json(entry, value);
        }
    }
    bundle.add_text(
        "notice.txt",
        "Redacted with libredev-common's current redactor. Review before distribution; template source and logs can still contain organization-sensitive information.\n",
    );

    collect_deployment(cp, ctx, &mut bundle).await;
    ensure_no_denied_read(&bundle)?;
    if let Some(workspace) = args.workspace.as_deref() {
        collect_workspace(cp, ctx, workspace, args.agent.as_deref(), &mut bundle).await;
    }
    ensure_no_denied_read(&bundle)?;

    let finished = bundle.finish()?;
    let output_path = output_path(args)?;
    write_atomic(&output_path, &finished.bytes)?;

    let summary = redact::redacted_json(&json!({
        "output": output_path.display().to_string(),
        "entries": finished.entries,
        "archive_bytes": finished.bytes.len(),
        "workspace": args.workspace,
        "agent": args.agent,
        "issues": finished.issues.clone(),
    }));
    match output {
        OutputFormat::Json => writeln!(out, "{}", serde_json::to_string_pretty(&summary)?)?,
        OutputFormat::Table => {
            writeln!(out, "Wrote support bundle to {}", output_path.display())?;
            writeln!(
                out,
                "{} entries, {} archive bytes; review the redaction notice before distribution",
                finished.entries,
                finished.bytes.len()
            )?;
            if !finished.issues.is_empty() {
                writeln!(
                    out,
                    "{} collection issue(s) recorded in manifest.json",
                    finished.issues.len()
                )?;
            }
        }
    }
    Ok(EXIT_OK)
}

fn output_path(args: &cli::SupportArgs) -> Result<PathBuf> {
    if let Some(path) = &args.output_file {
        if path.as_os_str().is_empty() || path == Path::new("-") {
            bail!("support --output-file requires a file path (not stdout)");
        }
        return Ok(path.clone());
    }
    let unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|error| anyhow!("system clock is before the Unix epoch: {error}"))?
        .as_secs();
    Ok(std::env::current_dir()
        .context("could not determine current directory for support bundle")?
        .join(format!("libredev-support-{unix}.zip")))
}

async fn probe_json(
    cp: &dyn ControlPlane,
    ctx: &Context,
    path: &str,
) -> std::result::Result<Value, String> {
    let bytes = match tokio::time::timeout(
        REQUEST_TIMEOUT,
        cp.get_bytes(ctx, path, MAX_RESPONSE_BYTES, REQUEST_TIMEOUT),
    )
    .await
    {
        Ok(Ok(bytes)) => bytes,
        Ok(Err(error)) => return Err(error.to_string()),
        Err(_) => {
            return Err(format!(
                "request timed out after {}s",
                REQUEST_TIMEOUT.as_secs()
            ));
        }
    };
    if bytes.is_empty() {
        return Ok(Value::Null);
    }
    serde_json::from_slice(&bytes).map_err(|error| format!("invalid JSON response: {error}"))
}

fn error_document(error: impl Into<String>) -> Value {
    json!({ "error": error.into() })
}

fn is_authorization_denial_message(message: &str) -> bool {
    message.starts_with("control plane returned HTTP 401:")
        || message.starts_with("control plane returned HTTP 403:")
        || message.starts_with("HTTP error: 401")
        || message.starts_with("HTTP error: 403")
        || message.starts_with("401 Unauthorized")
        || message.starts_with("403 Forbidden")
}

fn find_authorization_denial(value: &Value) -> Option<String> {
    match value {
        Value::Array(rows) => rows.iter().find_map(find_authorization_denial),
        Value::Object(map) => {
            for key in ["error", "config_error"] {
                if let Some(message) = map
                    .get(key)
                    .and_then(Value::as_str)
                    .filter(|message| is_authorization_denial_message(message))
                {
                    return Some(message.to_owned());
                }
            }
            map.values().find_map(find_authorization_denial)
        }
        _ => None,
    }
}

fn ensure_no_denied_read(bundle: &BundleBuilder) -> Result<()> {
    if let Some(error) = bundle.denial.as_deref() {
        bail!("support bundle read was denied: {}", redact::scrub_text(error));
    }
    Ok(())
}

async fn collect_probe(
    cp: &dyn ControlPlane,
    ctx: &Context,
    bundle: &mut BundleBuilder,
    entry: &str,
    path: &str,
) -> Option<Value> {
    if bundle.denial.is_some() {
        return None;
    }
    match probe_json(cp, ctx, path).await {
        Ok(mut value) => {
            sanitize_environment_fields(&mut value);
            bundle.add_json(entry, &value);
            Some(value)
        }
        Err(error) => {
            bundle.note_read_error(&error);
            bundle.add_json(entry, &error_document(error.clone()));
            bundle.issue(entry, &error);
            None
        }
    }
}

async fn collect_deployment(cp: &dyn ControlPlane, ctx: &Context, bundle: &mut BundleBuilder) {
    // The basic document already contains buildinfo and health. Add the
    // allow-listed operational/network views separately; no DERP/STUN claim is
    // made from these LibreDev relay views.
    for (entry, path) in [
        ("deployment/workspaces.json", "/api/v1/workspaces?limit=10"),
        ("network/relaymap.json", "/api/v1/mesh/relaymap"),
        ("network/regions.json", "/api/v1/regions"),
        ("deployment/config.json", "/api/v1/deployment/config"),
    ] {
        if bundle.denial.is_some() {
            return;
        }
        let value = collect_probe(cp, ctx, bundle, entry, path).await;
        if entry == "deployment/workspaces.json" {
            if let Some(value) = value {
                let truncated = workspace_list_truncated(&value);
                if truncated {
                    bundle.issue(entry, "workspace list is capped at 10 rows");
                }
            }
        }
    }
}

fn workspace_list_truncated(value: &Value) -> bool {
    let rows = value
        .as_array()
        .or_else(|| value.get("items").and_then(Value::as_array))
        .or_else(|| value.get("workspaces").and_then(Value::as_array));
    rows.is_some_and(|rows| rows.len() > MAX_WORKSPACES)
        || value
            .get("count")
            .and_then(Value::as_u64)
            .is_some_and(|count| count > MAX_WORKSPACES as u64)
        || value
            .get("next_cursor")
            .and_then(Value::as_str)
            .is_some_and(|cursor| !cursor.is_empty())
}

async fn collect_workspace(
    cp: &dyn ControlPlane,
    ctx: &Context,
    workspace: &str,
    wanted_agent: Option<&str>,
    bundle: &mut BundleBuilder,
) {
    // The same shared resolver normal commands use (owner/name parsing,
    // bare names defaulting to the caller, `limit=2` server-side filters,
    // and an id read before a UUID-shaped name retry), invoked under this
    // bundle's byte/timeout budget. The old local scan returned the first
    // bare-name match across all visible workspaces and could report "not
    // found" for a legal target past its 40×25-row bound; both are gone.
    let workspace_id = match crate::resolution::resolve_workspace_id_bounded(
        cp,
        ctx,
        workspace,
        MAX_RESPONSE_BYTES,
        REQUEST_TIMEOUT,
    )
    .await
    {
        Ok(id) => id,
        Err(error) => {
            bundle.note_read_error(&error);
            bundle.add_json("workspace/error.json", &error_document(error.clone()));
            bundle.issue(
                "workspace",
                &format!("could not resolve workspace: {error}"),
            );
            return;
        }
    };
    let workspace_path = format!("/api/v1/workspaces/{workspace_id}");
    let Some(workspace_body) =
        collect_probe(cp, ctx, bundle, "workspace/workspace.json", &workspace_path).await
    else {
        return;
    };

    let build_id = string_field(&workspace_body, &["latest_build", "id"]);
    let template_id = string_field(&workspace_body, &["template_id"]);
    let active_version = string_field(&workspace_body, &["template_active_version_id"]);
    let Some(build_id) = build_id else {
        bundle.issue("workspace", "workspace has no latest build id");
        return;
    };

    let build_path = format!("/api/v1/builds/{build_id}");
    let build_body = collect_probe(cp, ctx, bundle, "workspace/build.json", &build_path).await;
    let resources_path = format!("/api/v1/builds/{build_id}/resources");
    let resources =
        collect_probe(cp, ctx, bundle, "workspace/resources.json", &resources_path).await;
    if bundle.denial.is_some() {
        return;
    }

    let template_id = template_id.or_else(|| {
        build_body
            .as_ref()
            .and_then(|body| string_field(body, &["template_id"]))
    });
    let version_id = build_body
        .as_ref()
        .and_then(|body| string_field(body, &["template_version_id"]))
        .or(active_version);
    if let (Some(template_id), Some(version_id)) = (template_id.as_deref(), version_id.as_deref()) {
        collect_template(cp, ctx, bundle, template_id, version_id).await;
    } else {
        bundle.issue(
            "workspace/template",
            "template or active version id is unavailable",
        );
    }

    if !build_id.is_empty() {
        collect_parameters(cp, ctx, bundle, &build_id).await;
        collect_build_logs(cp, ctx, bundle, &build_id).await;
    }

    if bundle.denial.is_some() {
        return;
    }
    let agent = match select_resource_agent(resources.as_ref(), wanted_agent, workspace) {
        Ok(Some(agent)) => agent,
        Ok(None) => {
            bundle.issue(
                "agent",
                "agent selection unavailable because build resources were not collected",
            );
            return;
        }
        Err(error) => {
            let message = format!("{error:#}");
            bundle.add_json("agent/error.json", &error_document(message.clone()));
            bundle.issue("agent", &message);
            return;
        }
    };
    let Some(agent_id) = agent.get("id").and_then(Value::as_str) else {
        bundle.issue("agent", "selected agent has no id");
        return;
    };
    let safe_agent = sanitize_agent(agent);
    bundle.add_json("agent/agent.json", &safe_agent);
    let manifest_fallback = json!({
        "source": "build-resources-projection",
        "note": "The authorized live agent detail read was unavailable; this is projected from authorized build resources, not a live agent projection.",
        "agent_id": safe_agent.get("id").cloned().unwrap_or(Value::Null),
        "agent_name": safe_agent.get("name").cloned().unwrap_or(Value::Null),
        "workspace_id": workspace_body.get("id").cloned().unwrap_or(Value::Null),
        "workspace_name": workspace_body.get("name").cloned().unwrap_or(Value::Null),
        "workspace_build_id": build_id,
        "template_id": template_id,
        "directory": safe_agent.get("directory").cloned().unwrap_or(Value::Null),
        "connection_timeout_seconds": safe_agent.get("connection_timeout_seconds").cloned().unwrap_or(Value::Null),
        "environment_variables": safe_agent.get("environment_variables").cloned().unwrap_or(Value::Null),
        "apps": safe_agent.get("apps").cloned().unwrap_or(Value::Null),
        "scripts": safe_agent.get("scripts").cloned().unwrap_or(Value::Null),
        "metadata": safe_agent.get("metadata").cloned().unwrap_or(Value::Null),
    });
    collect_agent(cp, ctx, bundle, agent_id, manifest_fallback).await;
}

fn string_field(value: &Value, path: &[&str]) -> Option<String> {
    let mut current = value;
    for segment in path {
        current = current.get(*segment)?;
    }
    current.as_str().map(str::to_owned)
}

fn resource_rows(resources: &Value) -> Option<&[Value]> {
    resources
        .as_array()
        .or_else(|| resources.get("resources").and_then(Value::as_array))
        .or_else(|| resources.get("items").and_then(Value::as_array))
        .map(Vec::as_slice)
}

/// Select the original resource projection for the archive while using the
/// shared candidate resolver for every explicit request. The no-request
/// branch deliberately keeps support's historical first-root behavior;
/// diagnostics instead use `select_agent`'s one-root ambiguity rule.
fn select_resource_agent<'a>(
    resources: Option<&'a Value>,
    wanted: Option<&str>,
    workspace: &str,
) -> Result<Option<&'a Value>> {
    let Some(resources) = resources else {
        return Ok(None);
    };
    let rows = resource_rows(resources)
        .ok_or_else(|| anyhow!("malformed build resources response: expected an array"))?;
    let agents = agentresolve::collect_agents(rows);
    let selected: &AgentCandidate = match wanted {
        Some(wanted) => agentresolve::select_agent(
            &agents,
            Some(wanted),
            workspace,
            AGENT_SPECIFY_HINT,
        )?,
        None => {
            let Some(root) = agentresolve::first_root_agent(&agents) else {
                if agents.is_empty() {
                    bail!("workspace {workspace} has no agents in its latest build");
                }
                bail!(
                    "workspace {workspace} has no root agents in its latest build; child agents ({}) \
                     need an explicit selection ({AGENT_SPECIFY_HINT})",
                    agentresolve::describe_agents(&agents)
                );
            };
            root
        }
    };
    let agent = rows
        .iter()
        .flat_map(|resource| {
            resource
                .get("agents")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
        })
        .find(|agent| {
            agent.get("id").and_then(Value::as_str) == Some(selected.id.as_str())
        })
        .ok_or_else(|| anyhow!("selected agent {} disappeared from build resources", selected.id))?;
    Ok(Some(agent))
}

fn sanitize_environment_fields(value: &mut Value) {
    match value {
        Value::Object(map) => {
            for (key, child) in map {
                if key == "environment_variables" {
                    if let Some(environment) = child.as_object_mut() {
                        for value in environment.values_mut() {
                            if !value.is_null() {
                                *value = Value::String(redact::REDACTED.to_owned());
                            }
                        }
                    }
                } else {
                    sanitize_environment_fields(child);
                }
            }
        }
        Value::Array(items) => {
            for item in items {
                sanitize_environment_fields(item);
            }
        }
        _ => {}
    }
}

fn sanitize_agent(agent: &Value) -> Value {
    let mut agent = agent.clone();
    sanitize_environment_fields(&mut agent);
    agent
}

async fn collect_parameters(
    cp: &dyn ControlPlane,
    ctx: &Context,
    bundle: &mut BundleBuilder,
    build_id: &str,
) {
    if bundle.denial.is_some() {
        return;
    }
    let path = format!("/api/v1/builds/{build_id}/parameters");
    let parameters = match probe_json(cp, ctx, &path).await {
        Ok(parameters) => parameters,
        Err(error) => {
            bundle.note_read_error(&error);
            bundle.add_json("workspace/parameters.json", &error_document(error.clone()));
            bundle.issue("workspace/parameters", &error);
            return;
        }
    };
    // The server already redacts schema-marked sensitive values. Keep only
    // values it could not mark as sensitive by name or redaction marker; this
    // is deliberately conservative when an older server omits schema data.
    let filtered = match parameters {
        Value::Array(rows) => Value::Array(
            rows.into_iter()
                .filter(|row| {
                    let name = row.get("name").and_then(Value::as_str).unwrap_or_default();
                    let value = row.get("value").and_then(Value::as_str).unwrap_or_default();
                    !redact::is_sensitive_field(name) && value != "<redacted>" && !value.is_empty()
                })
                .collect(),
        ),
        other => other,
    };
    bundle.add_json("workspace/parameters.json", &filtered);
}

async fn collect_build_logs(
    cp: &dyn ControlPlane,
    ctx: &Context,
    bundle: &mut BundleBuilder,
    build_id: &str,
) {
    let mut after = 0_i64;
    for page in 0..MAX_LOG_PAGES {
        let path = format!("/api/v1/builds/{build_id}/logs?follow=false&after={after}");
        let entry = format!("workspace/build_logs/page-{page:03}.json");
        let Some(body) = collect_probe(cp, ctx, bundle, &entry, &path).await else {
            return;
        };
        let Some(rows) = body.as_array() else {
            bundle.issue(&entry, "build log page is not an array");
            return;
        };
        if rows.is_empty() {
            return;
        }
        let Some(next) = rows
            .last()
            .and_then(|row| row.get("id"))
            .and_then(Value::as_i64)
        else {
            bundle.issue(&entry, "build log page has no cursor id");
            return;
        };
        if next <= after {
            bundle.issue(&entry, "build log cursor did not advance");
            return;
        }
        after = next;
        if rows.len() < 500 {
            return;
        }
    }
    bundle.issue(
        "workspace/build_logs",
        "log collection reached the page bound",
    );
}

async fn collect_template(
    cp: &dyn ControlPlane,
    ctx: &Context,
    bundle: &mut BundleBuilder,
    template_id: &str,
    version_id: &str,
) {
    if bundle.denial.is_some() {
        return;
    }
    let template_path = format!("/api/v1/templates/{template_id}");
    collect_probe(cp, ctx, bundle, "workspace/template.json", &template_path).await;
    let version_path = format!("/api/v1/versions/{version_id}");
    collect_probe(
        cp,
        ctx,
        bundle,
        "workspace/template_version.json",
        &version_path,
    )
    .await;
    let parameters_path =
        format!("/api/v1/templates/{template_id}/versions/{version_id}/parameters");
    collect_probe(
        cp,
        ctx,
        bundle,
        "workspace/template_parameters.json",
        &parameters_path,
    )
    .await;

    let source_path = format!("/api/v1/templates/{template_id}/versions/{version_id}/source");
    let source = match probe_json(cp, ctx, &source_path).await {
        Ok(source) => source,
        Err(error) => {
            bundle.note_read_error(&error);
            bundle.add_json(
                "workspace/template_source.json",
                &error_document(error.clone()),
            );
            bundle.issue("workspace/template_source", &error);
            return;
        }
    };
    let file_count = source
        .get("files")
        .and_then(Value::as_array)
        .map_or(0, Vec::len);
    bundle.add_json(
        "workspace/template_source.json",
        &json!({
            "version_id": source.get("version_id").cloned().unwrap_or(Value::Null),
            "source_file_id": source.get("source_file_id").cloned().unwrap_or(Value::Null),
            "file_count": file_count,
        }),
    );
    let Some(files) = source.get("files").and_then(Value::as_array) else {
        bundle.issue(
            "workspace/template_source",
            "source response has no files array",
        );
        return;
    };
    let mut written = 0_usize;
    for (index, file) in files.iter().enumerate() {
        if written >= MAX_SOURCE_FILES {
            bundle.issue(
                "workspace/template_source",
                "source file count reached its bound",
            );
            break;
        }
        let Some(relative) = file.get("path").and_then(Value::as_str) else {
            bundle.issue("workspace/template_source", "source file has no path");
            continue;
        };
        let Some(content) = file.get("content").and_then(Value::as_str) else {
            bundle.issue(
                "workspace/template_source",
                &format!("source file {relative:?} has no text content"),
            );
            continue;
        };
        let Some(name) = safe_source_name(relative) else {
            bundle.issue(
                "workspace/template_source",
                &format!("unsafe source path {relative:?} was skipped"),
            );
            continue;
        };
        let entry = format!("workspace/template/source/{name}");
        if bundle.add_text(&entry, content) {
            written += 1;
        } else {
            bundle.issue(
                &entry,
                &format!("source file {index} exceeded an archive bound"),
            );
        }
    }
}

fn safe_source_name(relative: &str) -> Option<String> {
    if relative.is_empty()
        || relative.starts_with('/')
        || relative.contains('\\')
        || relative.chars().any(|ch| ch.is_control())
    {
        return None;
    }
    let mut components = Vec::new();
    for component in relative.split('/') {
        if component.is_empty() || component == "." || component == ".." || component.contains(':')
        {
            return None;
        }
        components.push(component);
    }
    Some(components.join("/"))
}

async fn collect_agent(
    cp: &dyn ControlPlane,
    ctx: &Context,
    bundle: &mut BundleBuilder,
    agent_id: &str,
    manifest_fallback: Value,
) {
    if bundle.denial.is_some() {
        return;
    }
    let ports_path = format!("/api/v1/agents/{agent_id}/listening-ports");
    collect_probe(cp, ctx, bundle, "agent/listening_ports.json", &ports_path).await;
    if bundle.denial.is_some() {
        return;
    }
    // The authorized live agent read (`GET /api/v1/agents/{agent_id}`) is
    // the user-session surface for the agent's manifest data: it serves
    // the same shared projection embedded in build resources, behind the
    // existence-hiding 404 and the workspace-read gate. There is
    // deliberately no user-facing `/agents/{id}/manifest` route, and the
    // agent-credential plane's `GET /api/v1/agent/manifest` must never be
    // substituted for it. On success the bundle carries the live
    // sanitized projection with no collection issue; on failure it keeps
    // the explicitly labelled build-resources fallback and records the
    // error — never a claim that a live projection was returned.
    let detail_path = format!("/api/v1/agents/{agent_id}");
    match probe_json(cp, ctx, &detail_path).await {
        Ok(detail) => {
            let mut manifest = json!({
                "source": "agent-detail-read",
                "note": "Live agent projection from GET /api/v1/agents/{agent_id} (workspace-read authorized).",
                "agent": detail,
            });
            sanitize_environment_fields(&mut manifest);
            bundle.add_json("agent/manifest.json", &manifest);
        }
        Err(error) => {
            bundle.note_read_error(&error);
            bundle.issue("agent/manifest", &error);
            bundle.add_json("agent/manifest.json", &manifest_fallback);
            if bundle.denial.is_some() {
                return;
            }
        }
    }
    collect_agent_debug_logs(cp, ctx, bundle, agent_id).await;

    let mut after = 0_i64;
    for page in 0..MAX_LOG_PAGES {
        let path = format!("/api/v1/agents/{agent_id}/startup-logs?after={after}&limit=500");
        let entry = format!("agent/startup_logs/page-{page:03}.json");
        let Some(body) = collect_probe(cp, ctx, bundle, &entry, &path).await else {
            return;
        };
        let Some(rows) = body.as_array() else {
            bundle.issue(&entry, "startup log page is not an array");
            return;
        };
        if rows.is_empty() {
            return;
        }
        let Some(next) = rows
            .last()
            .and_then(|row| row.get("id"))
            .and_then(Value::as_i64)
        else {
            bundle.issue(&entry, "startup log page has no cursor id");
            return;
        };
        if next <= after {
            bundle.issue(&entry, "startup log cursor did not advance");
            return;
        }
        after = next;
        if rows.len() < 500 {
            return;
        }
    }
    bundle.issue(
        "agent/startup_logs",
        "log collection reached the page bound",
    );
}

/// Wire name of the log-completeness header the debug-log proxy sets on
/// every success (mirrors the server's `agents::debug_proxy` and the
/// agent's local contract; HTTP names are case-insensitive).
const LOGS_TRUNCATION_HEADER: &str = "x-libredev-logs-truncated";

/// Capture the agent's runtime debug log stream
/// (`GET /api/v1/agents/{id}/debug/logs`) into `agent/logs.txt`.
///
/// The stream rides the workspace-read server proxy: the agent's local
/// API socket never leaves the workspace and the CLI never dials it (nor
/// may it — that plane is the agent's own credentials' neighborhood).
/// Every failure mode — older agents without the route, deployments
/// where no dial backend is wired (`503`), offline agents, timeouts, and
/// over-bound responses — records a collection issue and writes no log
/// entry: an absent section says "could not ask the agent", never "the
/// agent logged nothing". A success that reports truncation (or whose
/// completeness header is absent/mangled) is written with an explicit
/// in-band marker and an issue, so a partial capture can never be read
/// as a whole history. The bundle is the weakest-authorized copy of
/// these bytes, so they are scrubbed here before writing (the proxy
/// passes agent bytes through unchanged by design).
async fn collect_agent_debug_logs(
    cp: &dyn ControlPlane,
    ctx: &Context,
    bundle: &mut BundleBuilder,
    agent_id: &str,
) {
    if bundle.denial.is_some() {
        return;
    }
    const ENTRY: &str = "agent/logs.txt";
    let path = format!("/api/v1/agents/{agent_id}/debug/logs");
    let outcome = match tokio::time::timeout(
        REQUEST_TIMEOUT,
        cp.get_bytes_with_header(
            ctx,
            &path,
            MAX_RESPONSE_BYTES,
            REQUEST_TIMEOUT,
            LOGS_TRUNCATION_HEADER,
        ),
    )
    .await
    {
        Ok(result) => result,
        Err(_) => {
            bundle.issue(
                ENTRY,
                &format!("request timed out after {}s", REQUEST_TIMEOUT.as_secs()),
            );
            return;
        }
    };
    let (bytes, header) = match outcome {
        Ok(value) => value,
        Err(error) => {
            let message = error.to_string();
            bundle.note_read_error(&message);
            bundle.issue(ENTRY, &message);
            return;
        }
    };
    // Only an explicit `false` claims completeness; anything else —
    // including an absent or unparseable header — must read as "may be
    // incomplete", matching the proxy's and SDK's posture.
    let truncated = !header
        .as_deref()
        .is_some_and(|value| value.eq_ignore_ascii_case("false"));
    if bytes.is_empty() && truncated {
        bundle.issue(
            ENTRY,
            "log read returned no bytes and did not report a complete stream",
        );
        return;
    }
    let mut text = redact::scrub_text(&String::from_utf8_lossy(&bytes));
    if truncated {
        text.push_str("\n[libredev-cli: the log stream reported truncation; this capture may be incomplete]\n");
    }
    if !bundle.add_text(ENTRY, &text) {
        return;
    }
    if truncated {
        bundle.issue(ENTRY, "captured runtime logs reported truncation");
    }
}

/// A bounded collection of archive entries. Data entries leave room for a
/// manifest, and the manifest itself is subject to the same total ceiling.
struct BundleBuilder {
    entries: Vec<ArchiveEntry>,
    issues: Vec<String>,
    postgres_authentication: Option<Value>,
    /// First authentication/authorization failure. It is fatal to archive
    /// output even though other collection failures remain best-effort.
    denial: Option<String>,
    bytes: usize,
    max_bytes: usize,
    total_max_bytes: usize,
    max_entries: usize,
}

struct ArchiveEntry {
    name: String,
    data: Vec<u8>,
}

impl BundleBuilder {
    fn new(max_bytes: usize, max_entries: usize) -> Self {
        Self {
            entries: Vec::new(),
            issues: Vec::new(),
            postgres_authentication: None,
            denial: None,
            bytes: 0,
            max_bytes: max_bytes
                .saturating_sub(ARCHIVE_MANIFEST_RESERVE + ARCHIVE_ZIP_OVERHEAD_RESERVE),
            total_max_bytes: max_bytes,
            max_entries: max_entries.saturating_sub(1),
        }
    }

    fn note_read_error(&mut self, error: &str) {
        if self.denial.is_none() && is_authorization_denial_message(error) {
            self.denial = Some(redact::scrub_text(error));
        }
    }

    fn set_postgres_authentication(&mut self, projection: Value) {
        self.postgres_authentication = Some(projection);
    }

    fn issue(&mut self, entry: &str, message: &str) {
        if self.issues.len() >= MAX_ISSUES {
            return;
        }
        let message = message.chars().take(512).collect::<String>();
        self.issues
            .push(redact::scrub_text(&format!("{entry}: {message}")));
    }

    fn add_json(&mut self, name: &str, value: &Value) -> bool {
        let value = redact::redacted_json(value);
        let Ok(mut bytes) = serde_json::to_vec_pretty(&value) else {
            self.issue(name, "could not serialize JSON entry");
            return false;
        };
        bytes.push(b'\n');
        self.add_bytes(name, bytes)
    }

    fn add_text(&mut self, name: &str, text: &str) -> bool {
        self.add_bytes(name, redact::scrub_text(text).into_bytes())
    }

    fn add_bytes(&mut self, name: &str, data: Vec<u8>) -> bool {
        if !valid_archive_name(name) {
            self.issue(name, "unsafe archive entry name");
            return false;
        }
        if name.len() > MAX_ARCHIVE_NAME_BYTES {
            self.issue(name, "archive entry name exceeds its bound");
            return false;
        }
        if self.entries.len() >= self.max_entries {
            self.issue(name, "archive entry count bound reached");
            return false;
        }
        if data.len() > ARCHIVE_MAX_ENTRY_BYTES {
            self.issue(name, "entry exceeds the per-entry byte bound");
            return false;
        }
        if self.bytes.saturating_add(data.len()) > self.max_bytes {
            self.issue(name, "archive total byte bound reached");
            return false;
        }
        self.bytes += data.len();
        self.entries.push(ArchiveEntry {
            name: name.to_owned(),
            data,
        });
        true
    }

    fn finish(mut self) -> Result<FinishedBundle> {
        if let Some(error) = self.denial.as_deref() {
            bail!("support bundle read was denied: {}", redact::scrub_text(error));
        }
        let mut manifest = json!({
            "format": "libredev-support-bundle/1",
            "created_at_unix": SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |duration| duration.as_secs()),
            "redaction": "libredev-common current redactor; review before distribution",
            "caps": {
                "total_archive_bytes": self.total_max_bytes,
                "per_entry_bytes": ARCHIVE_MAX_ENTRY_BYTES,
                "entries": ARCHIVE_MAX_ENTRIES,
                "response_bytes": MAX_RESPONSE_BYTES,
                "request_timeout_seconds": REQUEST_TIMEOUT.as_secs(),
            },
            "entries": self.entries.iter().map(|entry| json!({"path": entry.name, "bytes": entry.data.len()})).collect::<Vec<_>>(),
            "issues": self.issues.clone(),
        });
        if let Some(projection) = &self.postgres_authentication {
            manifest["postgres_authentication"] = projection.clone();
        }
        let manifest = redact::redacted_json(&manifest);
        let mut manifest_bytes = serde_json::to_vec_pretty(&manifest)?;
        manifest_bytes.push(b'\n');
        if manifest_bytes.len() > ARCHIVE_MANIFEST_RESERVE {
            // Issue text is bounded, but a hostile set of long entry names can
            // still make metadata grow. Keep a valid, honest manifest rather
            // than exceeding the archive contract.
            manifest_bytes = serde_json::to_vec_pretty(&json!({
                "format": "libredev-support-bundle/1",
                "issues": ["manifest metadata exceeded its bound; see collection issues in the CLI summary"],
            }))?;
            manifest_bytes.push(b'\n');
        }
        if self.bytes.saturating_add(manifest_bytes.len())
            > self.max_bytes + ARCHIVE_MANIFEST_RESERVE
            || self.entries.len() > self.max_entries
        {
            bail!("support archive bounds could not be satisfied");
        }
        self.entries.push(ArchiveEntry {
            name: "manifest.json".to_owned(),
            data: manifest_bytes,
        });
        let bytes = write_zip(&self.entries)?;
        if bytes.len() > self.total_max_bytes {
            bail!("support ZIP exceeded its total byte bound");
        }
        Ok(FinishedBundle {
            bytes,
            entries: self.entries.len(),
            issues: self.issues,
        })
    }
}

struct FinishedBundle {
    bytes: Vec<u8>,
    entries: usize,
    issues: Vec<String>,
}

fn valid_archive_name(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with('/')
        && !name.contains('\\')
        && name
            .split('/')
            .all(|part| !part.is_empty() && part != "." && part != ".." && !part.contains(':'))
        && !name.chars().any(|ch| ch.is_control())
}

fn write_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| anyhow!("support output path has no UTF-8 file name"))?;
    let temporary = parent.join(format!(".{file_name}.{}.tmp", std::process::id()));
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temporary)
        .with_context(|| format!("create temporary support bundle {}", temporary.display()))?;
    let write_result = file.write_all(bytes).and_then(|()| file.sync_all());
    drop(file);
    let result = write_result.map_err(anyhow::Error::from).and_then(|()| {
        std::fs::rename(&temporary, path)
            .with_context(|| format!("rename support bundle to {}", path.display()))
    });
    if result.is_err() {
        let _ = std::fs::remove_file(&temporary);
    }
    result
}

// The archive is intentionally stored (not compressed), so the byte bound is
// also the exact uncompressed payload bound and no zip bomb can expand later.
// This small writer avoids adding a compression dependency to the CLI.
fn write_zip(entries: &[ArchiveEntry]) -> Result<Vec<u8>> {
    let mut output = Vec::new();
    let mut central = Vec::new();
    for entry in entries {
        let name = entry.name.as_bytes();
        let offset = u32::try_from(output.len()).map_err(|_| anyhow!("ZIP offset overflow"))?;
        let size = u32::try_from(entry.data.len()).map_err(|_| anyhow!("ZIP entry too large"))?;
        let crc = crc32(&entry.data);
        put_u32(&mut output, 0x0403_4b50);
        put_u16(&mut output, 20);
        put_u16(&mut output, 0x0800); // UTF-8 names
        put_u16(&mut output, 0); // stored
        put_u16(&mut output, 0);
        put_u16(&mut output, 0x0021); // 1980-01-01
        put_u32(&mut output, crc);
        put_u32(&mut output, size);
        put_u32(&mut output, size);
        put_u16(
            &mut output,
            u16::try_from(name.len()).map_err(|_| anyhow!("ZIP name too long"))?,
        );
        put_u16(&mut output, 0);
        output.extend_from_slice(name);
        output.extend_from_slice(&entry.data);

        put_u32(&mut central, 0x0201_4b50);
        put_u16(&mut central, 20);
        put_u16(&mut central, 20);
        put_u16(&mut central, 0x0800);
        put_u16(&mut central, 0);
        put_u16(&mut central, 0);
        put_u16(&mut central, 0x0021);
        put_u32(&mut central, crc);
        put_u32(&mut central, size);
        put_u32(&mut central, size);
        put_u16(
            &mut central,
            u16::try_from(name.len()).map_err(|_| anyhow!("ZIP name too long"))?,
        );
        put_u16(&mut central, 0);
        put_u16(&mut central, 0);
        put_u16(&mut central, 0);
        put_u16(&mut central, 0);
        put_u32(&mut central, 0);
        put_u32(&mut central, offset);
        central.extend_from_slice(name);
    }
    let central_offset = u32::try_from(output.len()).map_err(|_| anyhow!("ZIP offset overflow"))?;
    let central_size =
        u32::try_from(central.len()).map_err(|_| anyhow!("ZIP directory too large"))?;
    output.extend_from_slice(&central);
    let count = u16::try_from(entries.len()).map_err(|_| anyhow!("too many ZIP entries"))?;
    put_u32(&mut output, 0x0605_4b50);
    put_u16(&mut output, 0);
    put_u16(&mut output, 0);
    put_u16(&mut output, count);
    put_u16(&mut output, count);
    put_u32(&mut output, central_size);
    put_u32(&mut output, central_offset);
    put_u16(&mut output, 0);
    Ok(output)
}

fn put_u16(output: &mut Vec<u8>, value: u16) {
    output.extend_from_slice(&value.to_le_bytes());
}

fn put_u32(output: &mut Vec<u8>, value: u32) {
    output.extend_from_slice(&value.to_le_bytes());
}

fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = !0_u32;
    for byte in bytes {
        crc ^= u32::from(*byte);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0xedb8_8320 & (0_u32.wrapping_sub(crc & 1)));
        }
    }
    !crc
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mock_postgres_metadata() -> SupportBundleMetadata {
        SupportBundleMetadata {
            authentication_mode: "awsiamrds",
            refresh_before_seconds: 30,
        }
    }

    fn assert_closed_postgres_projection(value: &Value) {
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
                    assert_closed_postgres_projection(child);
                }
            }
            Value::Array(rows) => {
                for row in rows {
                    assert_closed_postgres_projection(row);
                }
            }
            Value::String(text) => {
                let text = text.to_ascii_lowercase();
                for forbidden in [
                    "ldv_at_",
                    "rds_token",
                    "connectioncredentials",
                    "connectionfactory",
                    "token",
                    "request",
                    "signer",
                    "factory",
                    "url",
                    "credential",
                    "postgresql://",
                    "postgres://",
                    "password",
                ] {
                    assert!(!text.contains(forbidden), "forbidden value {text}");
                }
            }
            _ => {}
        }
    }

    fn entry(name: &str, data: &[u8]) -> ArchiveEntry {
        ArchiveEntry {
            name: name.to_owned(),
            data: data.to_vec(),
        }
    }

    #[test]
    fn postgres_metadata_projection_is_closed_and_honest_when_unknown() {
        let metadata = mock_postgres_metadata();
        let available = postgres_authentication_projection(Some(&metadata));
        assert_eq!(
            available,
            json!({
                "status": "available",
                "authentication_mode": "awsiamrds",
                "refresh_before_seconds": 30
            })
        );
        assert_closed_postgres_projection(&available);
        assert_closed_postgres_projection(
            &serde_json::from_str(&serde_json::to_string(&available).expect("JSON"))
                .expect("decoded JSON"),
        );

        let unknown = postgres_authentication_projection(None);
        assert_eq!(unknown["status"], "unavailable");
        assert!(unknown.get("authentication_mode").is_none());
        assert!(unknown.get("refresh_before_seconds").is_none());
        assert!(!unknown.to_string().contains("password"));
        assert_closed_postgres_projection(&unknown);

        let hostile = SupportBundleMetadata {
            authentication_mode: "postgresql://user:rds-secret@db.internal",
            refresh_before_seconds: 30,
        };
        let rejected = postgres_authentication_projection(Some(&hostile));
        assert_eq!(rejected["status"], "unavailable");
        assert!(!rejected.to_string().contains("rds-secret"));
        assert!(!rejected.to_string().contains("postgresql://"));
        assert_closed_postgres_projection(&rejected);

        let debug = format!("{metadata:?}").to_ascii_lowercase();
        for forbidden in [
            "token",
            "request",
            "signer",
            "factory",
            "url",
            "credential",
            "password",
            "://",
        ] {
            assert!(!debug.contains(forbidden), "Debug leaked {forbidden}");
        }
    }

    #[test]
    fn zip_has_local_and_central_records_and_crc() {
        let bytes = write_zip(&[entry("a.json", b"{\"ok\":true}\n")]).expect("zip");
        assert_eq!(&bytes[..4], &[0x50, 0x4b, 0x03, 0x04]);
        assert!(
            bytes
                .windows(4)
                .any(|window| window == &[0x50, 0x4b, 0x01, 0x02])
        );
        assert!(
            bytes
                .windows(4)
                .any(|window| window == &[0x50, 0x4b, 0x05, 0x06])
        );
        assert_eq!(crc32(b"123456789"), 0xcbf4_3926);
    }

    #[test]
    fn builder_redacts_and_enforces_entry_and_total_bounds() {
        let total_bound = ARCHIVE_MANIFEST_RESERVE + ARCHIVE_ZIP_OVERHEAD_RESERVE + 4096;
        let mut builder = BundleBuilder::new(total_bound, 4);
        assert!(builder.add_json("a.json", &json!({"token": "ldv_at_secret", "ok": "yes"})));
        let rendered = String::from_utf8(builder.entries[0].data.clone()).expect("utf8");
        assert!(!rendered.contains("ldv_at_secret"));
        assert!(!builder.add_text("large.txt", &"x".repeat(ARCHIVE_MAX_ENTRY_BYTES + 1)));
        builder.issue(
            "errors",
            "Bearer ldv_at_0123456789ab_abcdefghijklmnopqrstuvwxyz0123",
        );
        assert!(builder.issues.iter().any(|issue| issue.contains("bound")));
        assert!(
            !builder
                .issues
                .iter()
                .any(|issue| issue.contains("abcdefghijklmnopqrstuvwxyz0123"))
        );
        let finished = builder.finish().expect("bounded archive");
        assert!(finished.bytes.len() <= total_bound);
    }

    #[test]
    fn experiment_support_entries_keep_redaction_and_byte_bounds() {
        let total_bound = ARCHIVE_MANIFEST_RESERVE + ARCHIVE_ZIP_OVERHEAD_RESERVE + 4096;
        let mut builder = BundleBuilder::new(total_bound, 4);
        assert!(builder.add_json(
            "server.json",
            &json!({
                "experiments": {
                    "fleet_build_updates": false,
                    "fleet_notifications": true
                },
                "token": "ldv_at_secret_must_not_be_copied"
            })
        ));
        let rendered = String::from_utf8(builder.entries[0].data.clone()).expect("utf8");
        assert!(rendered.contains("fleet_build_updates"));
        assert!(!rendered.contains("must_not_be_copied"));
        let finished = builder.finish().expect("bounded experiment archive");
        assert!(finished.bytes.len() <= total_bound);
    }

    fn stored_entries(bytes: &[u8]) -> Vec<(String, Vec<u8>)> {
        fn u16_at(bytes: &[u8], at: usize) -> usize {
            usize::from(u16::from_le_bytes([bytes[at], bytes[at + 1]]))
        }
        fn u32_at(bytes: &[u8], at: usize) -> usize {
            usize::try_from(u32::from_le_bytes([
                bytes[at],
                bytes[at + 1],
                bytes[at + 2],
                bytes[at + 3],
            ]))
            .unwrap()
        }
        let mut entries = Vec::new();
        let mut offset = 0_usize;
        while offset + 30 <= bytes.len() && &bytes[offset..offset + 4] == &[0x50, 0x4b, 0x03, 0x04]
        {
            let name_len = u16_at(bytes, offset + 26);
            let extra_len = u16_at(bytes, offset + 28);
            let size = u32_at(bytes, offset + 18);
            let name_start = offset + 30;
            let data_start = name_start + name_len + extra_len;
            let name =
                String::from_utf8(bytes[name_start..name_start + name_len].to_vec()).unwrap();
            let data = bytes[data_start..data_start + size].to_vec();
            entries.push((name, data));
            offset = data_start + size;
        }
        entries
    }

    #[test]
    fn finished_zip_contains_a_redacted_manifest_and_bounded_entries() {
        let mut builder = BundleBuilder::new(ARCHIVE_MAX_BYTES, 16);
        assert!(builder.add_json(
            "safe.json",
            &json!({"token": "ldv_at_0123456789ab_abcdefghijklmnopqrstuvwxyz0123", "ok": true})
        ));
        let finished = builder.finish().expect("archive");
        let entries = stored_entries(&finished.bytes);
        let manifest = entries
            .iter()
            .find(|(name, _)| name == "manifest.json")
            .expect("manifest");
        let document: Value = serde_json::from_slice(&manifest.1).expect("manifest JSON");
        assert_eq!(document["format"], "libredev-support-bundle/1");
        assert!(
            document["entries"]
                .as_array()
                .is_some_and(|rows| rows.len() == 1)
        );
        assert!(
            !String::from_utf8_lossy(&finished.bytes).contains("abcdefghijklmnopqrstuvwxyz0123")
        );
    }

    #[test]
    fn many_entries_cannot_exceed_the_total_zip_bound() {
        let mut builder = BundleBuilder::new(ARCHIVE_MAX_BYTES, ARCHIVE_MAX_ENTRIES);
        for index in 0..200 {
            let _ = builder.add_text(&format!("entries/{index}.txt"), &"x".repeat(100_000));
        }
        let finished = builder.finish().expect("bounded archive");
        assert!(finished.bytes.len() <= ARCHIVE_MAX_BYTES);
        assert!(finished.entries <= ARCHIVE_MAX_ENTRIES);
    }

    #[test]
    fn environment_values_are_redacted_recursively() {
        let mut value = json!({
            "environment_variables": {"PUBLIC_NAME": "do-not-include", "EMPTY": ""},
            "nested": [{"environment_variables": {"OTHER": "also-secret"}}],
        });
        sanitize_environment_fields(&mut value);
        assert_eq!(
            value["environment_variables"]["PUBLIC_NAME"],
            redact::REDACTED
        );
        assert_eq!(value["environment_variables"]["EMPTY"], redact::REDACTED);
        assert_eq!(
            value["nested"][0]["environment_variables"]["OTHER"],
            redact::REDACTED
        );
        assert!(!value.to_string().contains("do-not-include"));
        assert!(!value.to_string().contains("also-secret"));
    }

    #[test]
    fn basic_denial_detection_uses_probe_errors_not_arbitrary_text() {
        let denied = json!({"server": {"buildinfo": {
            "error": "control plane returned HTTP 403: denied"
        }}});
        assert!(find_authorization_denial(&denied).is_some());
        let unknown = json!({"agent": {"error": "unknown agent \"HTTP 403\""}});
        assert!(find_authorization_denial(&unknown).is_none());
    }

    #[test]
    fn support_selection_retains_children_and_preserves_first_root_default() {
        let resources = json!([{"agents": [
            {"id": "name-collision", "name": "agent-child", "parent_id": "root-one"},
            {"id": "agent-child", "name": "db", "parent_id": "root-one"},
            {"id": "root-one", "name": "one", "parent_id": null},
            {"id": "root-two", "name": "two", "parent_id": null},
        ]}]);
        for wanted in ["db", "agent-child"] {
            let selected = select_resource_agent(Some(&resources), Some(wanted), "alice/dev")
                .expect("explicit child selection")
                .expect("child row");
            assert_eq!(selected["id"], "agent-child");
            assert_eq!(selected["parent_id"], "root-one");
        }
        let selected = select_resource_agent(Some(&resources), None, "alice/dev")
            .expect("the legacy default must not become an ambiguity error")
            .expect("first root");
        assert_eq!(selected["id"], "root-one");
    }

    #[test]
    fn support_selection_explains_unknown_ambiguous_and_orphan_children() {
        let resources = json!([{"agents": [
            {"id": "root", "name": "main", "parent_id": null},
            {"id": "child-one", "name": "db", "parent_id": "root"},
            {"id": "child-two", "name": "db", "parent_id": "root"},
            {"id": "orphan", "name": "orphan", "parent_id": "gone"},
        ]}]);
        let error = select_resource_agent(Some(&resources), Some("db"), "alice/dev")
            .expect_err("duplicate child names must be ambiguous")
            .to_string();
        assert!(error.contains("ambiguous"), "{error}");
        assert!(error.contains("child-one, child-two"), "{error}");
        let error = select_resource_agent(Some(&resources), Some("missing"), "alice/dev")
            .expect_err("unknown names must not fall back")
            .to_string();
        assert!(error.contains("unknown agent"), "{error}");
        assert!(error.contains("orphan (under gone)"), "{error}");
        let selected = select_resource_agent(Some(&resources), Some("orphan"), "alice/dev")
            .expect("an orphan child is still explicitly selectable")
            .expect("orphan row");
        assert_eq!(selected["id"], "orphan");
        let child_only = json!([{"agents": [
            {"id": "orphan", "name": "orphan", "parent_id": "gone"},
        ]}]);
        let error = select_resource_agent(Some(&child_only), None, "alice/dev")
            .expect_err("a child must not become the implicit default")
            .to_string();
        assert!(error.contains("no root agents"), "{error}");
        assert!(error.contains("orphan (under gone)"), "{error}");
    }

    #[test]
    fn support_selection_skips_idless_and_malformed_rows() {
        let resources = json!([{"agents": [
            {"id": "root", "name": "main", "parent_id": null},
            {"name": "idless"},
            {"id": 42, "name": "numeric-id"},
            {"id": "bad-parent", "name": "bad", "parent_id": 42},
            {"id": "child", "name": "db", "parent_id": "root"},
        ]}]);
        let candidates = agentresolve::collect_agents(resource_rows(&resources).expect("rows"));
        assert_eq!(candidates.len(), 2, "only usable rows are candidates");
        let selected = select_resource_agent(Some(&resources), None, "alice/dev")
            .expect("valid root remains selectable")
            .expect("root");
        assert_eq!(selected["id"], "root");
        for wanted in ["idless", "bad-parent"] {
            let error = select_resource_agent(Some(&resources), Some(wanted), "alice/dev")
                .expect_err("unusable rows must not become selectable")
                .to_string();
            assert!(error.contains("unknown agent"), "{error}");
        }
    }

    #[test]
    fn source_names_cannot_escape_the_archive() {
        assert_eq!(safe_source_name("main.tf"), Some("main.tf".to_owned()));
        assert_eq!(
            safe_source_name("nested/main.tf"),
            Some("nested/main.tf".to_owned())
        );
        for bad in [
            "../secret",
            "/etc/passwd",
            "a/../../b",
            "a\\b",
            "a/./b",
            "C:/evil",
            "",
        ] {
            assert_eq!(safe_source_name(bad), None, "{bad}");
        }
    }

    /// How the fake answers the runtime debug-log proxy read.
    #[derive(Clone, Copy)]
    enum FakeLogs {
        /// Raw bytes plus an explicit `false` completeness header.
        Complete,
        /// The honest `503` an older agent or unwired deployment answers.
        Unavailable,
    }

    const USER_ID: &str = "01890a5c-45d7-7e89-8f3a-bcf4c924f305";

    struct FakeControlPlane {
        logs: FakeLogs,
        /// Simulate a live child-detail failure without changing the other
        /// best-effort collection behavior.
        child_detail_error: Option<u16>,
    }

    #[async_trait::async_trait]
    impl ControlPlane for FakeControlPlane {
        async fn send(
            &self,
            _ctx: &Context,
            _method: &str,
            path: &str,
            _body: Option<Value>,
        ) -> std::result::Result<Value, crate::client::ClientError> {
            const WORKSPACE: &str = "01890a5c-45d7-7e89-8f3a-bcf4c924f303";
            let value = match path {
                "/api/v1/buildinfo" => json!({
                    "version": "0.1.0",
                    "experiments": {
                        "fleet_build_updates": false,
                        "fleet_notifications": true
                    }
                }),
                "/api/v1/health" => json!({"version": "0.1.0"}),
                "/api/v1/workspaces?limit=10" => json!({"items": []}),
                // The shared resolver's bounded, filtered lookup and single
                // current-user read for a bare-name bundle target. Every other
                // list shape falls to the `Unsupported` arm below, so name-based
                // tests prove the old 40×25 page scan is gone.
                "/api/v1/workspaces?owner=me&name=dev&limit=2" => json!({
                    "items": [{
                        "id": WORKSPACE,
                        "name": "dev",
                        "owner_name": "alice",
                        "owner": {"id": USER_ID, "username": "alice"}
                    }],
                    "total": 1
                }),
                "/api/v1/users/me" => json!({"id": USER_ID, "username": "alice"}),
                p if p == format!("/api/v1/workspaces/{WORKSPACE}") => json!({
                    "id": WORKSPACE, "name": "dev", "owner_name": "alice",
                    "latest_build": {"id": "build-1"}, "template_id": "template-1",
                    "template_active_version_id": "version-1"
                }),
                "/api/v1/builds/build-1" => {
                    json!({"id": "build-1", "template_version_id": "version-1"})
                }
                "/api/v1/builds/build-1/resources" => json!([{"agents": [
                    {
                        "id": "agent-1", "name": "main", "parent_id": null,
                        "environment_variables": {"PUBLIC": "do-not-include"},
                        "directory": "/workspace"
                    },
                    {
                        "id": "agent-child", "name": "db", "parent_id": "agent-1",
                        "environment_variables": {"CHILD_SECRET": "child-environment-secret"},
                        "credentials": {
                            "token": "ldv_at_0123456789ab_abcdefghijklmnopqrstuvwxyz0123",
                            "password": "child-credential-secret"
                        },
                        "directory": "/workspace/child"
                    }
                ]}]),
                "/api/v1/builds/build-1/parameters" => json!([
                    {"name": "region", "value": "us"},
                    {"name": "password", "value": "<redacted>"}
                ]),
                p if p.starts_with("/api/v1/builds/build-1/logs") => json!([]),
                "/api/v1/templates/template-1" => json!({"id": "template-1"}),
                "/api/v1/versions/version-1" => json!({"id": "version-1"}),
                "/api/v1/templates/template-1/versions/version-1/parameters" => json!([]),
                "/api/v1/templates/template-1/versions/version-1/source" => json!({
                    "version_id": "version-1", "source_file_id": "file-1",
                    "files": [{"path": "main.tf", "content": "resource \"x\" \"y\" {}\n"}]
                }),
                "/api/v1/agents/agent-1/listening-ports" => json!({"ports": [9090]}),
                "/api/v1/agents/agent-1" => json!({
                    "id": "agent-1", "name": "main", "parent_id": null,
                    "status": "connected", "lifecycle_state": "ready",
                    "environment_variables": {"LIVE_SECRET": "do-not-include-live"},
                    "directory": "/workspace",
                }),
                "/api/v1/agents/agent-child/listening-ports" => json!({"ports": [9091]}),
                "/api/v1/agents/agent-child" => {
                    if let Some(status) = self.child_detail_error {
                        return Err(crate::client::ClientError::Api {
                            status,
                            message: if status == 403 {
                                "child agent read denied by workspace authorization".to_owned()
                            } else {
                                "child agent detail is temporarily unavailable".to_owned()
                            },
                        });
                    }
                    json!({
                        "id": "agent-child", "name": "db", "parent_id": "agent-1",
                        "status": "connected", "lifecycle_state": "ready",
                        "environment_variables": {"LIVE_CHILD_SECRET": "child-live-secret"},
                        "credentials": {"password": "child-live-credential-secret"},
                        "directory": "/workspace/child",
                    })
                }
                p if p.starts_with("/api/v1/agents/agent-1/startup-logs") => json!([]),
                p if p.starts_with("/api/v1/agents/agent-child/startup-logs") => json!([]),
                "/api/v1/mesh/relaymap" | "/api/v1/regions" | "/api/v1/deployment/config" => {
                    json!({})
                }
                other => {
                    return Err(crate::client::ClientError::Unsupported(format!(
                        "unexpected {other}"
                    )));
                }
            };
            Ok(value)
        }

        async fn get_bytes_with_header(
            &self,
            ctx: &Context,
            path: &str,
            max_bytes: usize,
            timeout: Duration,
            _header: &str,
        ) -> std::result::Result<(Vec<u8>, Option<String>), crate::client::ClientError> {
            if path == "/api/v1/agents/agent-1/debug/logs"
                || path == "/api/v1/agents/agent-child/debug/logs"
            {
                return match self.logs {
                    FakeLogs::Complete => {
                        let text = if path == "/api/v1/agents/agent-child/debug/logs" {
                            "child boot\ntoken ldv_at_0123456789ab_abcdefghijklmnopqrstuvwxyz0123 accepted\n"
                        } else {
                            "agent boot\ntoken ldv_at_0123456789ab_abcdefghijklmnopqrstuvwxyz0123 accepted\n"
                        };
                        Ok((text.as_bytes().to_vec(), Some("false".to_owned())))
                    }
                    FakeLogs::Unavailable => Err(crate::client::ClientError::Api {
                        status: 503,
                        message: "Agent runtime logs are unavailable: the agent is not reachable"
                            .to_owned(),
                    }),
                };
            }
            let bytes = ControlPlane::get_bytes(self, ctx, path, max_bytes, timeout).await?;
            Ok((bytes, None))
        }
    }

    /// Record the bounded resolver transport without changing the established
    /// bundle fake's answers or its debug-log specialization.
    struct BoundedRecordingControlPlane {
        inner: FakeControlPlane,
        calls: std::sync::Mutex<Vec<(String, usize, Duration)>>,
    }

    impl BoundedRecordingControlPlane {
        fn new(inner: FakeControlPlane) -> Self {
            Self {
                inner,
                calls: std::sync::Mutex::new(Vec::new()),
            }
        }

        fn calls(&self) -> Vec<(String, usize, Duration)> {
            self.calls.lock().expect("lock").clone()
        }
    }

    #[async_trait::async_trait]
    impl ControlPlane for BoundedRecordingControlPlane {
        async fn send(
            &self,
            ctx: &Context,
            method: &str,
            path: &str,
            body: Option<Value>,
        ) -> std::result::Result<Value, crate::client::ClientError> {
            self.inner.send(ctx, method, path, body).await
        }

        async fn get_bytes(
            &self,
            ctx: &Context,
            path: &str,
            max_bytes: usize,
            timeout: Duration,
        ) -> std::result::Result<Vec<u8>, crate::client::ClientError> {
            self.calls
                .lock()
                .expect("lock")
                .push((path.to_owned(), max_bytes, timeout));
            self.inner
                .get_bytes(ctx, path, max_bytes, timeout)
                .await
        }
    }

    struct BundleHarness {
        // Held to keep the tempdir alive while the bundle is read back.
        _dir: tempfile::TempDir,
        ctx: Context,
        args: cli::SupportArgs,
    }

    fn bundle_harness() -> BundleHarness {
        let dir = tempfile::tempdir().expect("tempdir");
        let output = dir.path().join("bundle.zip");
        let ctx = Context {
            url: Some(url::Url::parse("https://example.test").expect("url")),
            token: Some("token".to_owned()),
            token_from_store: false,
            stored_token_url: None,
            refused_stored_token: None,
            organization: None,
            headers: Vec::new(),
            proxy_headers: Vec::new(),
            header_command: None,
            global_config_dir: dir.path().to_owned(),
            store: crate::session::SessionStore::new(dir.path()),
            verbose: 0,
            no_open: false,
            force_tty: false,
            client_tls: None,
        };
        let args = cli::SupportArgs {
            workspace: Some("01890a5c-45d7-7e89-8f3a-bcf4c924f303".to_owned()),
            agent: Some("main".to_owned()),
            server_config: None,
            output_file: Some(output.clone()),
            output: OutputFormat::Json,
        };
        BundleHarness {
            _dir: dir,
            ctx,
            args,
        }
    }

    /// Routes only the runtime debug-log read through the real HTTP transport;
    /// the established fake keeps the rest of this focused fixture deterministic.
    struct HttpDebugLogsControlPlane {
        inner: FakeControlPlane,
        http: crate::client::HttpClient,
    }

    #[async_trait::async_trait]
    impl ControlPlane for HttpDebugLogsControlPlane {
        async fn send(
            &self,
            ctx: &Context,
            method: &str,
            path: &str,
            body: Option<Value>,
        ) -> std::result::Result<Value, crate::client::ClientError> {
            self.inner.send(ctx, method, path, body).await
        }

        async fn get_bytes_with_header(
            &self,
            ctx: &Context,
            path: &str,
            max_bytes: usize,
            timeout: Duration,
            header: &str,
        ) -> std::result::Result<(Vec<u8>, Option<String>), crate::client::ClientError> {
            if path == "/api/v1/agents/agent-1/debug/logs" {
                return self
                    .http
                    .get_bytes_with_header(ctx, path, max_bytes, timeout, header)
                    .await;
            }
            self.inner
                .get_bytes_with_header(ctx, path, max_bytes, timeout, header)
                .await
        }
    }

    async fn assert_http_debug_log_denial_is_fatal(status: u16, body: String) {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/v1/agents/agent-1/debug/logs"))
            .respond_with(ResponseTemplate::new(status).set_body_string(body))
            .mount(&server)
            .await;

        let mut harness = bundle_harness();
        harness.ctx.url = Some(url::Url::parse(&server.uri()).expect("wiremock URL"));
        let output = harness
            .args
            .output_file
            .clone()
            .expect("harness sets an output file");
        let cp = HttpDebugLogsControlPlane {
            inner: FakeControlPlane {
                logs: FakeLogs::Complete,
                child_detail_error: None,
            },
            http: crate::client::HttpClient::new(),
        };
        let mut out = Vec::new();
        let error = run(
            &cp,
            &harness.ctx,
            &harness.args,
            OutputFormat::Json,
            &mut out,
        )
        .await
        .expect_err("an HTTP authorization denial must fail the archive");
        let message = error.to_string();
        assert!(
            message.contains("support bundle read was denied"),
            "{message}"
        );
        assert!(message.contains(&format!("HTTP {status}")), "{message}");
        assert!(!output.exists(), "HTTP {status} created a ZIP");
        assert!(out.is_empty(), "HTTP {status} wrote a summary: {out:?}");
    }

    #[tokio::test]
    async fn oversized_http_401_debug_log_denial_writes_no_bundle_or_summary() {
        assert_http_debug_log_denial_is_fatal(401, "x".repeat(MAX_RESPONSE_BYTES + 1)).await;
    }

    #[tokio::test]
    async fn oversized_http_403_debug_log_denial_writes_no_bundle_or_summary() {
        assert_http_debug_log_denial_is_fatal(403, "x".repeat(MAX_RESPONSE_BYTES + 1)).await;
    }

    #[tokio::test]
    async fn ordinary_http_debug_log_denials_write_no_bundle_or_summary() {
        for status in [401_u16, 403] {
            assert_http_debug_log_denial_is_fatal(
                status,
                r#"{"message":"debug log read denied"}"#.to_owned(),
            )
            .await;
        }
    }

    #[tokio::test]
    async fn complete_workspace_bundle_is_written_and_scrubbed() {
        let harness = bundle_harness();
        let output = harness
            .args
            .output_file
            .clone()
            .expect("harness sets an output file");
        let mut out = Vec::new();
        run(
            &FakeControlPlane {
                logs: FakeLogs::Complete,
                child_detail_error: None,
            },
            &harness.ctx,
            &harness.args,
            OutputFormat::Json,
            &mut out,
        )
        .await
        .expect("full bundle");
        let bytes = std::fs::read(&output).expect("ZIP output");
        assert!(bytes.starts_with(b"PK\x03\x04"));
        let rendered = String::from_utf8_lossy(&bytes).into_owned();
        assert!(!rendered.contains("do-not-include"));
        // The live detail projection's environment values are scrubbed
        // like every other copy, and the raw debug-log capture loses its
        // token material to the redactor before the ZIP is written.
        assert!(!rendered.contains("do-not-include-live"));
        assert!(!rendered.contains("abcdefghijklmnopqrstuvwxyz0123"));
        let entries = stored_entries(&bytes);
        let parameters = entries
            .iter()
            .find(|(name, _)| name == "workspace/parameters.json")
            .expect("parameters");
        let parameters: Value = serde_json::from_slice(&parameters.1).expect("parameters JSON");
        assert_eq!(parameters[0]["value"], "us");
        assert!(parameters.as_array().is_some_and(|rows| rows.len() == 1));
        // The manifest section carries the LIVE projection from the
        // authorized agent detail read, not the build-resources fallback.
        let manifest = entries
            .iter()
            .find(|(name, _)| name == "agent/manifest.json")
            .expect("agent manifest");
        let manifest: Value = serde_json::from_slice(&manifest.1).expect("manifest JSON");
        assert_eq!(manifest["source"], "agent-detail-read");
        assert_eq!(manifest["agent"]["id"], "agent-1");
        assert_eq!(
            manifest["agent"]["environment_variables"]["LIVE_SECRET"],
            redact::REDACTED
        );
        // The runtime debug logs land as a redacted raw section.
        let logs = entries
            .iter()
            .find(|(name, _)| name == "agent/logs.txt")
            .expect("agent runtime logs");
        let logs = String::from_utf8_lossy(&logs.1).into_owned();
        assert!(logs.contains("agent boot"), "{logs}");
        drop(harness);
    }

    #[tokio::test]
    async fn postgres_metadata_reaches_server_json_zip_and_manifest() {
        let harness = bundle_harness();
        let output = harness
            .args
            .output_file
            .clone()
            .expect("harness sets an output file");
        let metadata = mock_postgres_metadata();
        let expected = postgres_authentication_projection(Some(&metadata));
        let mut out = Vec::new();
        run_with_metadata(
            &FakeControlPlane {
                logs: FakeLogs::Complete,
                child_detail_error: None,
            },
            &harness.ctx,
            &harness.args,
            OutputFormat::Json,
            &mut out,
            Some(&metadata),
        )
        .await
        .expect("bundle with closed PostgreSQL metadata");

        let bytes = std::fs::read(&output).expect("ZIP output");
        assert!(bytes.len() <= ARCHIVE_MAX_BYTES);
        let entries = stored_entries(&bytes);
        assert!(entries.len() <= ARCHIVE_MAX_ENTRIES);
        let server = entries
            .iter()
            .find(|(name, _)| name == "server.json")
            .expect("server JSON ZIP entry");
        let server: Value = serde_json::from_slice(&server.1).expect("server JSON");
        assert_eq!(server["postgres_authentication"], expected);
        assert_closed_postgres_projection(&server["postgres_authentication"]);
        assert_eq!(
            server["experiments"],
            json!({
                "fleet_build_updates": false,
                "fleet_notifications": true
            })
        );

        let manifest = entries
            .iter()
            .find(|(name, _)| name == "manifest.json")
            .expect("bundle manifest");
        let manifest: Value = serde_json::from_slice(&manifest.1).expect("manifest JSON");
        assert_eq!(manifest["postgres_authentication"], expected);
        assert_closed_postgres_projection(&manifest["postgres_authentication"]);
        let summary: Value = serde_json::from_slice(&out).expect("summary JSON");
        assert_eq!(summary["entries"], json!(entries.len()));
        drop(harness);
    }

    #[tokio::test]
    async fn unavailable_postgres_metadata_is_honest_and_best_effort() {
        let harness = bundle_harness();
        let output = harness
            .args
            .output_file
            .clone()
            .expect("harness sets an output file");
        let mut out = Vec::new();
        // Use the production entry point: this CLI context has no runtime
        // connector metadata and must not invent a password mode or window.
        run(
            &FakeControlPlane {
                logs: FakeLogs::Complete,
                child_detail_error: None,
            },
            &harness.ctx,
            &harness.args,
            OutputFormat::Json,
            &mut out,
        )
        .await
        .expect("unavailable metadata remains a non-denial best-effort issue");

        assert!(output.exists());
        assert!(!out.is_empty(), "best-effort bundle wrote a summary");
        let bytes = std::fs::read(output).expect("ZIP output");
        let entries = stored_entries(&bytes);
        let server = entries
            .iter()
            .find(|(name, _)| name == "server.json")
            .expect("server JSON ZIP entry");
        let server: Value = serde_json::from_slice(&server.1).expect("server JSON");
        let projection = &server["postgres_authentication"];
        assert_eq!(projection["status"], "unavailable");
        assert!(projection.get("authentication_mode").is_none());
        assert!(projection.get("refresh_before_seconds").is_none());
        assert!(!projection.to_string().contains("password"));
        assert_closed_postgres_projection(projection);
        assert_eq!(
            server["experiments"],
            json!({
                "fleet_build_updates": false,
                "fleet_notifications": true
            })
        );

        let manifest = entries
            .iter()
            .find(|(name, _)| name == "manifest.json")
            .expect("bundle manifest");
        let manifest: Value = serde_json::from_slice(&manifest.1).expect("manifest JSON");
        assert_eq!(&manifest["postgres_authentication"], projection);
        assert!(manifest["issues"].as_array().is_some_and(|issues| {
            issues.iter().any(|issue| {
                issue.as_str().is_some_and(|issue| {
                    issue.contains("postgres_authentication")
                        && issue.contains("unavailable")
                        && issue.contains("inferred")
                })
            })
        }));
        drop(harness);
    }

    // --- Gate 100 production wrapper ----------------------------------------
    //
    // The `run` entry point now resolves runtime metadata from the server's
    // authenticated deployment-config transport before reaching the internal
    // seam. These tests drive the real wrapper end to end.

    /// Serves the reviewed deployment-config transport on top of the basic
    /// fake, standing in for a server whose boot composition published
    /// credential-free runtime metadata through the additive options. The
    /// denial is stored closed and rebuilt per call because `ClientError`
    /// is not `Clone`.
    enum Served {
        Document(Value),
        Denied,
    }

    impl Served {
        fn answer(&self) -> std::result::Result<Value, crate::client::ClientError> {
            match self {
                Served::Document(document) => Ok(document.clone()),
                Served::Denied => Err(crate::client::ClientError::Api {
                    status: 403,
                    message: "deployment configuration is not authorized".to_owned(),
                }),
            }
        }
    }

    struct MetadataControlPlane {
        inner: FakeControlPlane,
        deployment_config: Served,
    }

    #[async_trait::async_trait]
    impl ControlPlane for MetadataControlPlane {
        async fn send(
            &self,
            ctx: &Context,
            method: &str,
            path: &str,
            body: Option<Value>,
        ) -> std::result::Result<Value, crate::client::ClientError> {
            if path == "/api/v1/deployment/config" {
                return self.deployment_config.answer();
            }
            self.inner.send(ctx, method, path, body).await
        }
    }

    fn served_deployment_config(mode: &str, seconds: u64) -> Value {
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

    fn bundle_entry(entries: &[(String, Vec<u8>)], name: &str) -> Value {
        serde_json::from_slice(
            &entries
                .iter()
                .find(|(entry, _)| entry == name)
                .unwrap_or_else(|| panic!("missing entry {name}"))
                .1,
        )
        .expect("entry JSON")
    }

    fn manifest_issue_mentions(entries: &[(String, Vec<u8>)], needle: &str) -> bool {
        bundle_entry(entries, "manifest.json")["issues"]
            .as_array()
            .is_some_and(|issues| {
                issues.iter().any(|issue| {
                    issue.as_str().is_some_and(|issue| issue.contains(needle))
                })
            })
    }

    #[tokio::test]
    async fn production_wrapper_projects_server_resolved_metadata_into_the_bundle() {
        let harness = bundle_harness();
        let output = harness
            .args
            .output_file
            .clone()
            .expect("harness sets an output file");
        let cp = MetadataControlPlane {
            inner: FakeControlPlane {
                logs: FakeLogs::Complete,
                child_detail_error: None,
            },
            deployment_config: Served::Document(served_deployment_config("awsiamrds", 45)),
        };
        let mut out = Vec::new();
        run(
            &cp,
            &harness.ctx,
            &harness.args,
            OutputFormat::Json,
            &mut out,
        )
        .await
        .expect("production bundle with server-resolved metadata");
        let expected = json!({
            "status": "available",
            "authentication_mode": "awsiamrds",
            "refresh_before_seconds": 45
        });
        let entries = stored_entries(&std::fs::read(&output).expect("ZIP output"));
        let server = bundle_entry(&entries, "server.json");
        assert_eq!(server["postgres_authentication"], expected);
        assert_closed_postgres_projection(&server["postgres_authentication"]);
        let manifest = bundle_entry(&entries, "manifest.json");
        assert_eq!(manifest["postgres_authentication"], expected);
        assert_closed_postgres_projection(&manifest["postgres_authentication"]);
        // An available runtime projection records no availability issue,
        // and the gate-84 experiment entries survive the additive wiring.
        assert!(!manifest_issue_mentions(&entries, "postgres_authentication"));
        assert_eq!(
            server["experiments"],
            json!({
                "fleet_build_updates": false,
                "fleet_notifications": true
            })
        );

        // Parity: the wrapper resolves exactly what the internal seam is
        // handed for the same runtime metadata.
        let mut seam_out = Vec::new();
        run_with_metadata(
            &cp,
            &harness.ctx,
            &harness.args,
            OutputFormat::Json,
            &mut seam_out,
            Some(&SupportBundleMetadata {
                authentication_mode: "awsiamrds",
                refresh_before_seconds: 45,
            }),
        )
        .await
        .expect("seam bundle with identical metadata");
        let seam_entries = stored_entries(&std::fs::read(&output).expect("seam ZIP"));
        assert_eq!(
            bundle_entry(&seam_entries, "server.json")["postgres_authentication"],
            server["postgres_authentication"]
        );
        assert_eq!(
            bundle_entry(&seam_entries, "manifest.json")["postgres_authentication"],
            manifest["postgres_authentication"]
        );
        drop(harness);
    }

    #[tokio::test]
    async fn production_wrapper_denied_metadata_read_keeps_the_existing_fatal_lane() {
        let harness = bundle_harness();
        let output = harness
            .args
            .output_file
            .clone()
            .expect("harness sets an output file");
        // A resolver denial is swallowed (no error envelope enters the basic
        // document), while the bundle's own deployment-config collection
        // still surfaces the denial through the pre-existing fatal lane:
        // no ZIP and no summary. The wrapper must not reorder that.
        let cp = MetadataControlPlane {
            inner: FakeControlPlane {
                logs: FakeLogs::Complete,
                child_detail_error: None,
            },
            deployment_config: Served::Denied,
        };
        let mut out = Vec::new();
        let error = run(
            &cp,
            &harness.ctx,
            &harness.args,
            OutputFormat::Json,
            &mut out,
        )
        .await
        .expect_err("an authorized-read denial stays fatal for archives");
        assert!(error.to_string().contains("denied"), "{error}");
        assert!(!output.exists(), "a denied read writes no bundle");
        assert!(out.is_empty(), "a denied read writes no summary");
        drop(harness);
    }

    #[tokio::test]
    async fn production_wrapper_rejects_hostile_metadata_without_echo() {
        let harness = bundle_harness();
        let output = harness
            .args
            .output_file
            .clone()
            .expect("harness sets an output file");
        let cp = MetadataControlPlane {
            inner: FakeControlPlane {
                logs: FakeLogs::Complete,
                child_detail_error: None,
            },
            deployment_config: Served::Document(served_deployment_config(
                "postgresql://user:rds-secret@db.internal",
                30,
            )),
        };
        let mut out = Vec::new();
        run(
            &cp,
            &harness.ctx,
            &harness.args,
            OutputFormat::Json,
            &mut out,
        )
        .await
        .expect("a hostile mode stays the honest unavailable state");
        let entries = stored_entries(&std::fs::read(&output).expect("ZIP output"));
        let expected = postgres_authentication_projection(None);
        let server = bundle_entry(&entries, "server.json");
        assert_eq!(server["postgres_authentication"], expected);
        assert_closed_postgres_projection(&server["postgres_authentication"]);
        let projection = &server["postgres_authentication"];
        assert!(!projection.to_string().contains("rds-secret"), "echoed mode");
        assert!(!projection.to_string().contains("postgresql://"), "echoed URL");
        assert_eq!(
            bundle_entry(&entries, "manifest.json")["postgres_authentication"],
            expected
        );
        assert!(manifest_issue_mentions(&entries, "postgres_authentication"));
        drop(harness);
    }

    #[tokio::test]
    async fn bounded_bare_name_uses_one_identity_read_with_the_same_byte_and_timeout_bounds() {
        let harness = bundle_harness();
        let cp = BoundedRecordingControlPlane::new(FakeControlPlane {
            logs: FakeLogs::Complete,
            child_detail_error: None,
        });
        let id = crate::resolution::resolve_workspace_id_bounded(
            &cp,
            &harness.ctx,
            "dev",
            MAX_RESPONSE_BYTES,
            REQUEST_TIMEOUT,
        )
        .await
        .expect("the owned bare-name row resolves");
        assert_eq!(id, harness.args.workspace.as_deref().expect("workspace id"));
        assert_eq!(
            cp.calls(),
            vec![
                (
                    "/api/v1/workspaces?owner=me&name=dev&limit=2".to_owned(),
                    MAX_RESPONSE_BYTES,
                    REQUEST_TIMEOUT,
                ),
                (
                    "/api/v1/users/me".to_owned(),
                    MAX_RESPONSE_BYTES,
                    REQUEST_TIMEOUT,
                ),
            ],
            "one list and one identity read, each with the bundle's existing bounds"
        );
    }

    #[tokio::test]
    async fn bounded_direct_uuid_uses_one_detail_read_and_no_identity_read() {
        let harness = bundle_harness();
        let reference = harness
            .args
            .workspace
            .clone()
            .expect("harness uses a direct workspace id");
        let cp = BoundedRecordingControlPlane::new(FakeControlPlane {
            logs: FakeLogs::Complete,
            child_detail_error: None,
        });
        let id = crate::resolution::resolve_workspace_id_bounded(
            &cp,
            &harness.ctx,
            &reference,
            MAX_RESPONSE_BYTES,
            REQUEST_TIMEOUT,
        )
        .await
        .expect("the direct id resolves");
        assert_eq!(id, reference);
        assert_eq!(
            cp.calls(),
            vec![(
                format!("/api/v1/workspaces/{reference}"),
                MAX_RESPONSE_BYTES,
                REQUEST_TIMEOUT,
            )],
            "a direct UUID never fetches /users/me"
        );
    }

    #[tokio::test]
    async fn a_named_bundle_target_resolves_through_the_shared_bounded_lookup() {
        // The old support path scanned up to 40 pages of 25 unfiltered
        // rows and reported "not found" for legal targets past its 1,000
        // row bound. The shared resolver answers with one bounded
        // `?owner=me&name=...&limit=2` query and one matching `/users/me`
        // read instead — the fake only understands that query and identity
        // answer (other list shapes hit its `Unsupported` arm), so a resolved
        // bundle proves the page scan is gone.
        let harness = bundle_harness();
        let mut args = harness.args.clone();
        args.workspace = Some("dev".to_owned());
        let output = args.output_file.clone().expect("harness sets an output file");
        let mut out = Vec::new();
        run(
            &FakeControlPlane {
                logs: FakeLogs::Unavailable,
                child_detail_error: None,
            },
            &harness.ctx,
            &args,
            OutputFormat::Json,
            &mut out,
        )
        .await
        .expect("named bundle");
        let bytes = std::fs::read(&output).expect("ZIP output");
        let entries = stored_entries(&bytes);
        assert!(
            entries
                .iter()
                .any(|(name, _)| name == "workspace/workspace.json"),
            "the name resolved to the workspace document: {:?}",
            entries.iter().map(|(name, _)| name).collect::<Vec<_>>()
        );
        assert!(
            !entries
                .iter()
                .any(|(name, _)| name == "workspace/error.json"),
            "a resolved target must not record a resolution error"
        );
        drop(harness);
    }

    #[tokio::test]
    async fn child_bundle_selection_redacts_every_projection_and_stays_bounded() {
        for wanted in ["db", "agent-child"] {
            let harness = bundle_harness();
            let output = harness
                .args
                .output_file
                .clone()
                .expect("harness sets an output file");
            let mut args = harness.args.clone();
            args.agent = Some(wanted.to_owned());
            let mut out = Vec::new();
            run(
                &FakeControlPlane {
                    logs: FakeLogs::Complete,
                    child_detail_error: None,
                },
                &harness.ctx,
                &args,
                OutputFormat::Json,
                &mut out,
            )
            .await
            .expect("child bundle");
            let bytes = std::fs::read(&output).expect("child ZIP output");
            assert!(bytes.len() <= ARCHIVE_MAX_BYTES);
            let rendered = String::from_utf8_lossy(&bytes);
            for secret in [
                "child-environment-secret",
                "child-credential-secret",
                "child-live-secret",
                "child-live-credential-secret",
                "abcdefghijklmnopqrstuvwxyz0123",
            ] {
                assert!(!rendered.contains(secret), "child secret {secret} leaked");
            }
            let entries = stored_entries(&bytes);
            let agent = entries
                .iter()
                .find(|(name, _)| name == "agent/agent.json")
                .expect("selected child projection");
            let agent: Value = serde_json::from_slice(&agent.1).expect("child JSON");
            assert_eq!(agent["id"], "agent-child");
            assert_eq!(agent["parent_id"], "agent-1");
            assert_eq!(
                agent["environment_variables"]["CHILD_SECRET"],
                redact::REDACTED
            );
            assert_eq!(agent["credentials"], redact::REDACTED);
            let manifest = entries
                .iter()
                .find(|(name, _)| name == "agent/manifest.json")
                .expect("child manifest");
            let manifest: Value = serde_json::from_slice(&manifest.1).expect("manifest JSON");
            assert_eq!(manifest["source"], "agent-detail-read");
            assert_eq!(manifest["agent"]["id"], "agent-child");
            assert_eq!(
                manifest["agent"]["environment_variables"]["LIVE_CHILD_SECRET"],
                redact::REDACTED
            );
            assert_eq!(manifest["agent"]["credentials"], redact::REDACTED);
            let logs = entries
                .iter()
                .find(|(name, _)| name == "agent/logs.txt")
                .expect("child runtime logs");
            assert!(String::from_utf8_lossy(&logs.1).contains("child boot"));
        }
    }

    #[tokio::test]
    async fn no_request_bundle_keeps_the_root_when_a_child_is_present() {
        let harness = bundle_harness();
        let output = harness
            .args
            .output_file
            .clone()
            .expect("harness sets an output file");
        let mut args = harness.args.clone();
        args.agent = None;
        let mut out = Vec::new();
        run(
            &FakeControlPlane {
                logs: FakeLogs::Complete,
                child_detail_error: None,
            },
            &harness.ctx,
            &args,
            OutputFormat::Json,
            &mut out,
        )
        .await
        .expect("root-default bundle");
        let bytes = std::fs::read(output).expect("root-default ZIP");
        let entries = stored_entries(&bytes);
        let agent = entries
            .iter()
            .find(|(name, _)| name == "agent/agent.json")
            .expect("default root projection");
        let agent: Value = serde_json::from_slice(&agent.1).expect("root JSON");
        assert_eq!(agent["id"], "agent-1");
    }

    #[tokio::test]
    async fn denied_child_read_writes_no_bundle_or_summary() {
        let harness = bundle_harness();
        let output = harness
            .args
            .output_file
            .clone()
            .expect("harness sets an output file");
        let mut args = harness.args.clone();
        args.agent = Some("db".to_owned());
        let mut out = Vec::new();
        let metadata = mock_postgres_metadata();
        let error = run_with_metadata(
            &FakeControlPlane {
                logs: FakeLogs::Complete,
                child_detail_error: Some(403),
            },
            &harness.ctx,
            &args,
            OutputFormat::Json,
            &mut out,
            Some(&metadata),
        )
        .await
        .expect_err("a denied child read must fail the bundle");
        assert!(error.to_string().contains("HTTP 403"), "{error}");
        let error_text = format!("{error:#}").to_ascii_lowercase();
        for forbidden in [
            "token",
            "request",
            "signer",
            "factory",
            "credential",
            "password",
            "://",
        ] {
            assert!(!error_text.contains(forbidden), "error leaked {forbidden}");
        }
        assert!(out.is_empty(), "denied reads must not write a summary: {out:?}");
        assert!(!output.exists(), "denied reads must not create a ZIP");
    }

    #[tokio::test]
    async fn child_collection_failures_keep_honest_manifest_and_log_issues() {
        let harness = bundle_harness();
        let output = harness
            .args
            .output_file
            .clone()
            .expect("harness sets an output file");
        let mut args = harness.args.clone();
        args.agent = Some("db".to_owned());
        let mut out = Vec::new();
        run(
            &FakeControlPlane {
                logs: FakeLogs::Unavailable,
                child_detail_error: Some(503),
            },
            &harness.ctx,
            &args,
            OutputFormat::Json,
            &mut out,
        )
        .await
        .expect("non-denial failures remain best-effort");
        let bytes = std::fs::read(output).expect("fallback ZIP");
        assert!(bytes.len() <= ARCHIVE_MAX_BYTES);
        let rendered = String::from_utf8_lossy(&bytes);
        assert!(!rendered.contains("child-environment-secret"));
        assert!(!rendered.contains("child-credential-secret"));
        let entries = stored_entries(&bytes);
        assert!(
            entries.iter().all(|(name, _)| name != "agent/logs.txt"),
            "an unavailable child log stream must not become an empty file"
        );
        let agent_manifest = entries
            .iter()
            .find(|(name, _)| name == "agent/manifest.json")
            .expect("labelled fallback manifest");
        let agent_manifest: Value =
            serde_json::from_slice(&agent_manifest.1).expect("fallback JSON");
        assert_eq!(agent_manifest["source"], "build-resources-projection");
        assert_eq!(agent_manifest["agent_id"], "agent-child");
        assert_eq!(
            agent_manifest["environment_variables"]["CHILD_SECRET"],
            redact::REDACTED
        );
        let manifest = entries
            .iter()
            .find(|(name, _)| name == "manifest.json")
            .expect("bundle manifest");
        let manifest: Value = serde_json::from_slice(&manifest.1).expect("manifest JSON");
        let issues = manifest["issues"].as_array().expect("issues array");
        assert!(issues.iter().any(|issue| {
            issue
                .as_str()
                .is_some_and(|issue| issue.contains("agent/manifest") && issue.contains("503"))
        }));
        assert!(issues.iter().any(|issue| {
            issue.as_str().is_some_and(|issue| {
                issue.contains("agent/logs.txt") && issue.contains("unavailable")
            })
        }));
    }

    #[tokio::test]
    async fn unavailable_agent_debug_logs_record_an_issue_not_an_empty_file() {
        // An older agent or unwired dial backend answers the honest 503:
        // the bundle must record a collection issue and carry NO
        // agent/logs.txt — an empty file would lie that the agent logged
        // nothing. The rest of the bundle still completes.
        let harness = bundle_harness();
        let output = harness
            .args
            .output_file
            .clone()
            .expect("harness sets an output file");
        let mut out = Vec::new();
        run(
            &FakeControlPlane {
                logs: FakeLogs::Unavailable,
                child_detail_error: None,
            },
            &harness.ctx,
            &harness.args,
            OutputFormat::Json,
            &mut out,
        )
        .await
        .expect("bundle with unavailable logs");
        let bytes = std::fs::read(output).expect("ZIP output");
        let entries = stored_entries(&bytes);
        assert!(
            entries.iter().all(|(name, _)| name != "agent/logs.txt"),
            "no log entry may be written for an agent that could not be asked"
        );
        let manifest = entries
            .iter()
            .find(|(name, _)| name == "manifest.json")
            .expect("bundle manifest");
        let manifest: Value = serde_json::from_slice(&manifest.1).expect("manifest JSON");
        assert!(
            manifest["issues"]
                .as_array()
                .is_some_and(
                    |issues| issues.iter().any(|issue| issue
                        .as_str()
                        .is_some_and(|issue| issue.contains("agent/logs.txt")
                            && issue.contains("unavailable")))
                ),
            "the honest 503 must be recorded: {manifest}"
        );
        // The manifest section still uses the live detail read; log
        // availability never changes the projection source.
        let agent_manifest = entries
            .iter()
            .find(|(name, _)| name == "agent/manifest.json")
            .expect("agent manifest");
        let agent_manifest: Value =
            serde_json::from_slice(&agent_manifest.1).expect("manifest JSON");
        assert_eq!(agent_manifest["source"], "agent-detail-read");
        drop(harness);
    }
}
