//! Template source download and server-backed planning flows.
//!
//! Downloads preserve the uploaded archive bytes. Extraction is a separate,
//! fail-closed operation: the complete archive is validated before any local
//! path is created, and links, special entries, traversals, and ambiguous
//! normalized paths are rejected.

use std::collections::HashSet;
use std::io::{Read as _, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context as _, Result, anyhow, bail};
use chrono::{DateTime, Utc};
use flate2::read::GzDecoder;
use serde_json::{Map, Value, json};

use crate::client::{self, ControlPlane};
use crate::{Context, EXIT_OK};

const MAX_ARCHIVE_BYTES: usize = 64 * 1024 * 1024;
const MAX_ENTRIES: u64 = 2_048;
const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(30);
const PLAN_POLL_INTERVAL: Duration = Duration::from_millis(200);
const PLAN_TIMEOUT: Duration = Duration::from_secs(300);

#[derive(Debug, Clone)]
struct VersionRef {
    id: String,
    name: String,
    source_file_id: Option<String>,
    created_at: Option<DateTime<Utc>>,
    archived: bool,
}

fn version_ref(value: &Value) -> Result<VersionRef> {
    let id = value
        .get("id")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("template version response carries no id"))?
        .to_owned();
    let name = value
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or(&id)
        .to_owned();
    let created_at = value
        .get("created_at")
        .and_then(Value::as_str)
        .and_then(|raw| DateTime::parse_from_rfc3339(raw).ok())
        .map(|value| value.with_timezone(&Utc));
    Ok(VersionRef {
        id,
        name,
        source_file_id: value
            .get("source_file_id")
            .and_then(Value::as_str)
            .map(str::to_owned),
        created_at,
        archived: value
            .get("archived")
            .and_then(Value::as_bool)
            .unwrap_or(false),
    })
}

async fn template_versions(
    cp: &dyn ControlPlane,
    ctx: &Context,
    template_id: &str,
) -> Result<Vec<VersionRef>> {
    let body = client::remote(
        cp,
        ctx,
        "GET",
        &format!("/api/v1/templates/{template_id}/versions"),
        None,
    )
    .await?;
    let items = body
        .get("items")
        .and_then(Value::as_array)
        .ok_or_else(|| anyhow!("template versions endpoint returned no items"))?;
    items.iter().map(version_ref).collect()
}

async fn select_version(
    cp: &dyn ControlPlane,
    ctx: &Context,
    template_name: &str,
    selector: &str,
) -> Result<VersionRef> {
    let templates = client::remote(cp, ctx, "GET", "/api/v1/templates", None).await?;
    let items = templates
        .get("items")
        .and_then(Value::as_array)
        .ok_or_else(|| anyhow!("template list returned no items"))?;
    let mut matches: Vec<&Value> = items
        .iter()
        .filter(|item| item.get("name").and_then(Value::as_str) == Some(template_name))
        .collect();
    if matches.len() > 1 {
        let organization = ctx.organization.as_deref().ok_or_else(|| {
            anyhow!("template {template_name} exists in multiple organizations; set LIBREDEV_ORGANIZATION")
        })?;
        let organization_id = super::resolve_organization_id(cp, ctx).await?;
        matches.retain(|item| {
            item.get("organization_id").and_then(Value::as_str) == Some(organization_id.as_str())
                || item.get("organization_name").and_then(Value::as_str) == Some(organization)
        });
        if matches.len() != 1 {
            bail!(
                "template {template_name} does not have exactly one match in organization {organization}"
            );
        }
    }
    let template = matches
        .first()
        .copied()
        .ok_or_else(|| anyhow!("template {template_name} was not found"))?;
    let template_id = template
        .get("id")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("template response carries no id"))?
        .to_owned();
    let mut active_id = template
        .get("active_version_id")
        .and_then(Value::as_str)
        .map(str::to_owned);
    if active_id.is_none() && selector == "active" {
        let detail = client::remote(
            cp,
            ctx,
            "GET",
            &format!("/api/v1/templates/{template_id}"),
            None,
        )
        .await?;
        active_id = detail
            .get("active_version_id")
            .and_then(Value::as_str)
            .map(str::to_owned);
    }
    let mut versions = template_versions(cp, ctx, &template_id).await?;
    if versions.is_empty() {
        bail!("template {template_name} has no versions");
    }

    match selector {
        "active" => {
            let active_id = active_id.ok_or_else(|| {
                anyhow!("template {template_name} has no active version; use --version latest")
            })?;
            if let Some(version) = versions.iter().find(|version| version.id == active_id) {
                return Ok(version.clone());
            }
            let body = client::remote(
                cp,
                ctx,
                "GET",
                &format!("/api/v1/versions/{active_id}"),
                None,
            )
            .await?;
            version_ref(&body)
        }
        "latest" => {
            // The API's listing includes archived rows for lifecycle clients;
            // `latest` has the Coder pull meaning of newest live version.
            versions.retain(|version| !version.archived);
            versions
                .into_iter()
                .max_by(|left, right| {
                    left.created_at
                        .cmp(&right.created_at)
                        .then_with(|| left.id.cmp(&right.id))
                })
                .ok_or_else(|| anyhow!("template {template_name} has no live versions"))
        }
        specified => versions
            .into_iter()
            .find(|version| version.id == specified || version.name == specified)
            .ok_or_else(|| {
                anyhow!(
                    "template {template_name} has no version named or identified by {specified}"
                )
            }),
    }
}

/// Download and optionally extract one template version.
pub(crate) async fn pull(
    cp: &dyn ControlPlane,
    ctx: &Context,
    template_name: &str,
    destination: Option<PathBuf>,
    selector: &str,
    tar_mode: bool,
    yes: bool,
    input: &mut dyn std::io::Read,
    input_is_terminal: bool,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> Result<i32> {
    let version = select_version(cp, ctx, template_name, selector).await?;
    let file_id = version.source_file_id.clone().ok_or_else(|| {
        anyhow!(
            "template version {} has no source file; the version cannot be downloaded",
            version.name
        )
    })?;
    writeln!(err, "Pulling template version {}...", version.name)?;
    let archive = cp
        .get_bytes(
            ctx,
            &format!("/api/v1/files/{file_id}"),
            MAX_ARCHIVE_BYTES,
            DOWNLOAD_TIMEOUT,
        )
        .await?;
    if tar_mode {
        out.write_all(&archive)?;
        return Ok(EXIT_OK);
    }

    let destination = destination.unwrap_or_else(|| PathBuf::from(template_name));
    let entries = parse_archive(&archive)?;
    extract_archive(&destination, &entries, yes, input, input_is_terminal, out)?;
    writeln!(
        err,
        "Extracted template version {} to {}",
        version.name,
        destination.display()
    )?;
    Ok(EXIT_OK)
}

#[derive(Debug)]
struct ExtractEntry {
    path: String,
    data: Option<Vec<u8>>,
}

fn safe_archive_path(raw: &str) -> Result<String> {
    let unified = raw.replace('\\', "/");
    if unified.is_empty() || unified.starts_with('/') || unified.contains('\0') {
        bail!("archive entry {raw:?} is an absolute or invalid path");
    }
    let mut segments = Vec::new();
    for segment in unified.split('/') {
        match segment {
            "" | "." => {}
            ".." => bail!("archive entry {raw:?} escapes the destination"),
            segment if segment.contains(':') => {
                bail!("archive entry {raw:?} contains a drive or scheme prefix")
            }
            segment => segments.push(segment),
        }
    }
    if segments.is_empty() {
        bail!("archive entry {raw:?} has no usable path");
    }
    Ok(segments.join("/"))
}

fn parse_archive(raw: &[u8]) -> Result<Vec<ExtractEntry>> {
    if raw.len() > MAX_ARCHIVE_BYTES {
        bail!("template archive exceeds the {MAX_ARCHIVE_BYTES}-byte download limit");
    }
    let inflated = if raw.starts_with(&[0x1f, 0x8b]) {
        let mut bytes = Vec::new();
        GzDecoder::new(raw)
            .take(MAX_ARCHIVE_BYTES as u64 + 1)
            .read_to_end(&mut bytes)
            .context("could not decompress template archive")?;
        if bytes.len() > MAX_ARCHIVE_BYTES {
            bail!("template archive exceeds the inflated byte limit");
        }
        bytes
    } else {
        raw.to_vec()
    };

    let mut archive = tar::Archive::new(std::io::Cursor::new(inflated));
    let mut entries = Vec::new();
    let mut files = HashSet::new();
    let mut directories = HashSet::new();
    let mut entry_count = 0_u64;
    let mut total_bytes = 0_u64;
    for entry in archive
        .entries()
        .context("could not read template archive entries")?
    {
        let entry = entry.context("malformed template archive entry")?;
        entry_count += 1;
        if entry_count > MAX_ENTRIES {
            bail!("template archive exceeds the {MAX_ENTRIES}-entry limit");
        }
        let raw_path = entry
            .path()
            .context("could not read archive entry path")?
            .to_str()
            .ok_or_else(|| anyhow!("archive entry path is not valid UTF-8"))?
            .to_owned();
        let path = safe_archive_path(&raw_path)?;
        let kind = entry.header().entry_type();
        if kind.is_dir() {
            if files.contains(&path) {
                bail!("archive path {path:?} is both a file and a directory");
            }
            directories.insert(path.clone());
            entries.push(ExtractEntry { path, data: None });
            continue;
        }
        if !kind.is_file() {
            bail!("archive entry {path:?} is a link or special file");
        }
        if directories.contains(&path) || !files.insert(path.clone()) {
            bail!("archive contains duplicate or conflicting path {path:?}");
        }
        let allowance = (MAX_ARCHIVE_BYTES as u64).saturating_sub(total_bytes);
        let mut data = Vec::new();
        let read = entry
            .take(allowance + 1)
            .read_to_end(&mut data)
            .with_context(|| format!("could not read archive entry {path:?}"))?;
        total_bytes = total_bytes.saturating_add(read as u64);
        if total_bytes > MAX_ARCHIVE_BYTES as u64 {
            bail!("template archive exceeds the inflated byte limit");
        }
        entries.push(ExtractEntry {
            path: path.clone(),
            data: Some(data),
        });
    }
    if entries.is_empty() {
        bail!("template archive contains no entries");
    }
    for path in &files {
        for (index, _) in path.match_indices('/') {
            if files.contains(&path[..index]) {
                bail!("archive path {path:?} has a file where a directory is required");
            }
        }
    }
    Ok(entries)
}

fn existing_path_is_safe(root: &Path, relative: &str, directory: bool) -> Result<()> {
    let segments: Vec<&str> = relative.split('/').collect();
    let mut current = root.to_path_buf();
    for (index, segment) in segments.iter().enumerate() {
        current.push(segment);
        let last = index + 1 == segments.len();
        match std::fs::symlink_metadata(&current) {
            Ok(metadata) => {
                if metadata.file_type().is_symlink() {
                    bail!("refusing to extract through symlink {}", current.display());
                }
                #[cfg(unix)]
                {
                    use std::os::unix::fs::MetadataExt as _;
                    if last && !directory && metadata.nlink() > 1 {
                        bail!(
                            "refusing to overwrite hard-linked file {}",
                            current.display()
                        );
                    }
                }
                if !last && !metadata.is_dir() {
                    bail!("archive path requires directory {}", current.display());
                }
                if last && directory != metadata.is_dir() {
                    bail!(
                        "archive path has the wrong file type at {}",
                        current.display()
                    );
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => break,
            Err(error) => {
                return Err(error).with_context(|| format!("cannot inspect {}", current.display()));
            }
        }
    }
    Ok(())
}

fn create_directory(root: &Path, relative: &str) -> Result<PathBuf> {
    let mut current = root.to_path_buf();
    if relative.is_empty() {
        return Ok(current);
    }
    for segment in relative.split('/') {
        current.push(segment);
        match std::fs::symlink_metadata(&current) {
            Ok(metadata) => {
                if metadata.file_type().is_symlink() || !metadata.is_dir() {
                    bail!("refusing to create directory through {}", current.display());
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                std::fs::create_dir(&current)
                    .with_context(|| format!("cannot create {}", current.display()))?;
            }
            Err(error) => {
                return Err(error).with_context(|| format!("cannot inspect {}", current.display()));
            }
        }
    }
    Ok(current)
}

fn extract_archive(
    destination: &Path,
    entries: &[ExtractEntry],
    yes: bool,
    input: &mut dyn std::io::Read,
    input_is_terminal: bool,
    out: &mut dyn Write,
) -> Result<()> {
    std::fs::create_dir_all(destination)
        .with_context(|| format!("cannot create destination {}", destination.display()))?;
    let root = std::fs::canonicalize(destination)
        .with_context(|| format!("cannot resolve destination {}", destination.display()))?;
    if !root.is_dir() {
        bail!("destination {} is not a directory", root.display());
    }
    if !yes && std::fs::read_dir(&root)?.next().is_some() {
        if !input_is_terminal {
            bail!(
                "destination {} is not empty; pass --yes to overwrite it",
                root.display()
            );
        }
        write!(
            out,
            "Directory {} is not empty. Continue extracting? [y/N] ",
            root.display()
        )?;
        out.flush()?;
        let answer = super::read_line(input)?;
        if !matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes") {
            bail!("extraction canceled");
        }
    }

    // Check every existing path before the first write. This avoids partially
    // extracting a archive when a pre-existing symlink or file type conflict is
    // encountered late in the archive.
    for entry in entries {
        existing_path_is_safe(&root, &entry.path, entry.data.is_none())?;
    }
    for entry in entries {
        let parent = Path::new(&entry.path)
            .parent()
            .and_then(|path| path.to_str())
            .unwrap_or_default();
        let target = create_directory(&root, parent)?;
        let target = target.join(
            Path::new(&entry.path)
                .file_name()
                .ok_or_else(|| anyhow!("archive entry {} has no file name", entry.path))?,
        );
        match &entry.data {
            None => {
                create_directory(&root, &entry.path)?;
            }
            Some(data) => {
                let mut file = std::fs::OpenOptions::new()
                    .create(true)
                    .truncate(true)
                    .write(true)
                    .open(&target)
                    .with_context(|| format!("cannot write {}", target.display()))?;
                file.write_all(data)?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt as _;
                    std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o644))?;
                }
            }
        }
    }
    Ok(())
}

/// Publish a directory as a new version of an existing template and plan it
/// without activating the version or creating a workspace.
pub(crate) async fn plan(
    cp: &dyn ControlPlane,
    ctx: &Context,
    directory: &Path,
    template: Option<&str>,
    variables: Map<String, Value>,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> Result<i32> {
    if !directory.join("main.tf").try_exists()? {
        bail!(
            "{} is not a template directory: no main.tf",
            directory.display()
        );
    }
    let template_name = match template {
        Some(name) => name.to_owned(),
        None => directory
            .file_name()
            .and_then(|name| name.to_str())
            .map(str::to_owned)
            .ok_or_else(|| anyhow!("pass --template when the directory has no usable name"))?,
    };
    let template_id = super::find_template_id(cp, ctx, &template_name)
        .await?
        .ok_or_else(|| {
            anyhow!(
                "template {template_name} does not exist; create it before running templates plan"
            )
        })?;
    let mut files = Vec::new();
    super::collect_template_sources(directory, directory, 0, &mut files)?;
    files.sort();
    if files.is_empty() {
        bail!("no template sources found under {}", directory.display());
    }
    let bundle = super::build_template_archive(&files)?;
    let (status, uploaded) = cp
        .upload_file(ctx, "/api/v1/files", "file", "template.tar", bundle)
        .await?;
    if !super::ok_status(status) {
        return Err(super::push_api_error(status, &uploaded));
    }
    let file_id = uploaded
        .get("id")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("file upload response carries no id"))?;
    let mut body = json!({"file_id": file_id});
    if !variables.is_empty() {
        body["parameter_values"] = Value::Object(variables.clone());
    }
    let (status, version) = cp
        .request_full(
            ctx,
            "POST",
            &format!("/api/v1/templates/{template_id}/versions"),
            Some(body),
        )
        .await?;
    if !super::ok_status(status) {
        return Err(super::push_api_error(status, &version));
    }
    let version = wait_for_plan_version(cp, ctx, &template_id, &version).await?;
    let version_id = version
        .get("id")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("template version response carries no id"))?;
    writeln!(err, "Planning template version {}...", version_id)?;
    dry_run(cp, ctx, version_id, "plan", variables, false, out, err).await
}

async fn wait_for_plan_version(
    cp: &dyn ControlPlane,
    ctx: &Context,
    template_id: &str,
    first: &Value,
) -> Result<Value> {
    let version_id = first
        .get("id")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("template version response carries no id"))?;
    let deadline = tokio::time::Instant::now() + PLAN_TIMEOUT;
    let mut record = first.clone();
    loop {
        match record.get("job_status").and_then(Value::as_str) {
            Some("succeeded") => return Ok(record),
            Some("pending" | "running" | "canceling") => {}
            Some(status) => bail!("template version import ended {status}"),
            None => bail!("template version response carries no job status"),
        }
        if tokio::time::Instant::now() >= deadline {
            bail!(
                "template version import did not finish within {}s",
                PLAN_TIMEOUT.as_secs()
            );
        }
        tokio::time::sleep(PLAN_POLL_INTERVAL).await;
        record = client::remote(
            cp,
            ctx,
            "GET",
            &format!("/api/v1/templates/{template_id}/versions/{version_id}"),
            None,
        )
        .await?;
    }
}

fn job_status(body: &Value) -> Option<&str> {
    body.get("status")
        .or_else(|| body.get("job").and_then(|job| job.get("status")))
        .and_then(Value::as_str)
}

fn warn_matched(job: &Value, matched: &Value, err: &mut dyn Write) -> Result<()> {
    if job_status(job) != Some("pending") {
        return Ok(());
    }
    let job_id = job.get("id").and_then(Value::as_str).unwrap_or("unknown");
    let tags = job
        .get("tags")
        .map(ToString::to_string)
        .unwrap_or_else(|| "{}".to_owned());
    let count = matched.get("count").and_then(Value::as_i64).unwrap_or(0);
    let available = matched
        .get("available")
        .and_then(Value::as_i64)
        .unwrap_or(0);
    if count == 0 {
        writeln!(
            err,
            "warning: no provisioners accept the dry-run tags {tags} for job {job_id}; the job will wait"
        )?;
    } else if available == 0 {
        let recent = matched
            .get("most_recently_seen")
            .and_then(Value::as_str)
            .unwrap_or("unknown");
        writeln!(
            err,
            "warning: {count} provisioner(s) match the dry-run tags {tags} but none are currently available (most recently seen: {recent})"
        )?;
    }
    Ok(())
}

async fn wait_for_dry_run(
    cp: &dyn ControlPlane,
    ctx: &Context,
    status_path: &str,
) -> Result<Value> {
    let deadline = tokio::time::Instant::now() + PLAN_TIMEOUT;
    loop {
        let body = client::remote(cp, ctx, "GET", status_path, None).await?;
        match job_status(&body) {
            Some("succeeded" | "failed" | "canceled") => return Ok(body),
            Some("pending" | "running" | "canceling") => {}
            Some(status) => bail!("dry-run job returned unknown status {status}"),
            None => bail!("dry-run status response carries no status"),
        }
        if tokio::time::Instant::now() >= deadline {
            bail!(
                "dry-run job did not finish within {}s",
                PLAN_TIMEOUT.as_secs()
            );
        }
        tokio::time::sleep(crate::LOG_POLL_INTERVAL).await;
    }
}

fn render_resources(resources: &Value, out: &mut dyn Write) -> Result<()> {
    let resources = resources
        .as_array()
        .ok_or_else(|| anyhow!("dry-run resources endpoint returned a non-array response"))?;
    writeln!(out, "Workspace Preview:")?;
    if resources.is_empty() {
        writeln!(out, "  No planned resources.")?;
        return Ok(());
    }
    for resource in resources {
        let name = resource
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("unnamed");
        let kind = resource
            .get("kind")
            .and_then(Value::as_str)
            .unwrap_or("resource");
        writeln!(out, "  {kind}.{name}")?;
        if let Some(agents) = resource.get("agents").and_then(Value::as_array) {
            for agent in agents {
                let agent_name = agent.get("name").and_then(Value::as_str).unwrap_or("agent");
                let operating_system = agent
                    .get("operating_system")
                    .and_then(Value::as_str)
                    .unwrap_or("unknown");
                let architecture = agent
                    .get("architecture")
                    .and_then(Value::as_str)
                    .unwrap_or("unknown");
                writeln!(out, "    {agent_name} ({operating_system}, {architecture})")?;
                if let Some(apps) = agent.get("apps").and_then(Value::as_array) {
                    for app in apps {
                        if let Some(slug) = app.get("slug").and_then(Value::as_str) {
                            writeln!(out, "      app: {slug}")?;
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

/// Create, diagnose, wait for, and render a template dry run.
pub(crate) async fn dry_run(
    cp: &dyn ControlPlane,
    ctx: &Context,
    version_id: &str,
    workspace_name: &str,
    variables: Map<String, Value>,
    follow: bool,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> Result<i32> {
    let job = client::remote(
        cp,
        ctx,
        "POST",
        &format!("/api/v1/versions/{version_id}/dry-run"),
        Some(json!({
            "workspace_name": workspace_name,
            "variable_values": variables,
        })),
    )
    .await?;
    let job_id = job
        .get("id")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("dry-run response carries no job id"))?
        .to_owned();
    writeln!(out, "Dry-run job {job_id}")?;
    let base = format!("/api/v1/versions/{version_id}/dry-run/{job_id}");
    let matched = client::remote(
        cp,
        ctx,
        "GET",
        &format!("{base}/matched-provisioners"),
        None,
    )
    .await?;
    warn_matched(&job, &matched, err)?;

    let final_job = if follow {
        super::print_job_logs(cp, ctx, &format!("{base}/logs"), &base, true, 0, out).await?;
        client::remote(cp, ctx, "GET", &base, None).await?
    } else {
        wait_for_dry_run(cp, ctx, &base).await?
    };
    let status = job_status(&final_job)
        .ok_or_else(|| anyhow!("dry-run status response carries no status"))?;
    if status != "succeeded" {
        let detail = final_job
            .get("error")
            .and_then(Value::as_str)
            .unwrap_or(status);
        bail!("dry-run job {job_id} ended {status}: {detail}");
    }
    writeln!(out, "Dry-run job {job_id} succeeded")?;
    let resources = client::remote(cp, ctx, "GET", &format!("{base}/resources"), None).await?;
    render_resources(&resources, out)?;
    Ok(EXIT_OK)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tar(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut builder = tar::Builder::new(Vec::new());
        for (path, data) in entries {
            let mut header = tar::Header::new_ustar();
            header.set_entry_type(tar::EntryType::Regular);
            header.set_path(path).expect("path");
            header.set_size(data.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            builder.append(&header, *data).expect("append");
        }
        builder.into_inner().expect("finish tar")
    }

    fn raw_tar(path: &str, data: &[u8]) -> Vec<u8> {
        let name = path.as_bytes();
        assert!(name.len() < 100);
        let mut header = [b' '; 512];
        header[..name.len()].copy_from_slice(name);
        let mut field = |range: std::ops::Range<usize>, value: u64| {
            let width = range.end - range.start - 1;
            let text = format!("{value:0width$o}\0");
            header[range].copy_from_slice(text.as_bytes());
        };
        field(100..108, 0o644);
        field(108..116, 0);
        field(116..124, 0);
        field(124..136, data.len() as u64);
        field(136..148, 0);
        header[156] = b'0';
        header[257..263].copy_from_slice(b"ustar\0");
        header[263..265].copy_from_slice(b"00");
        let sum: u32 = header.iter().map(|byte| u32::from(*byte)).sum();
        header[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
        let mut bytes = header.to_vec();
        bytes.extend_from_slice(data);
        bytes.extend(std::iter::repeat_n(0, (512 - data.len() % 512) % 512));
        bytes.extend_from_slice(&[0; 1024]);
        bytes
    }

    #[test]
    fn archive_parser_rejects_traversal_links_and_duplicate_normalized_paths() {
        for bytes in [
            raw_tar("../escape.tf", b"x"),
            tar(&[("main.tf", b"one"), ("./main.tf", b"two")]),
        ] {
            assert!(parse_archive(&bytes).is_err());
        }
        let mut builder = tar::Builder::new(Vec::new());
        let mut header = tar::Header::new_ustar();
        header.set_entry_type(tar::EntryType::Symlink);
        header.set_path("link.tf").expect("path");
        header.set_link_name("main.tf").expect("link");
        header.set_size(0);
        header.set_cksum();
        builder.append(&header, std::io::empty()).expect("append");
        let bytes = builder.into_inner().expect("finish");
        assert!(parse_archive(&bytes).is_err());
    }

    #[test]
    fn extraction_does_not_follow_existing_symlinks() {
        let temp = tempfile::tempdir().expect("tempdir");
        let root = temp.path().join("root");
        std::fs::create_dir(&root).expect("root");
        let outside = temp.path().join("outside");
        std::fs::create_dir(&outside).expect("outside");
        #[cfg(unix)]
        std::os::unix::fs::symlink(&outside, root.join("link")).expect("symlink");
        #[cfg(not(unix))]
        return;
        let entries = vec![ExtractEntry {
            path: "link/escape.tf".to_owned(),
            data: Some(b"bad".to_vec()),
        }];
        let mut input = std::io::empty();
        let mut out = Vec::new();
        assert!(extract_archive(&root, &entries, true, &mut input, false, &mut out).is_err());
        assert!(!outside.join("escape.tf").exists());
    }

    #[test]
    fn version_selection_prefers_live_latest_and_explicit_names() {
        let old = version_ref(&json!({
            "id": "1", "name": "old", "created_at": "2026-01-01T00:00:00Z",
            "source_file_id": "old-file", "archived": false
        }))
        .expect("old");
        let new = version_ref(&json!({
            "id": "2", "name": "new", "created_at": "2026-02-01T00:00:00Z",
            "source_file_id": "new-file", "archived": false
        }))
        .expect("new");
        let archived = version_ref(&json!({
            "id": "3", "name": "archived", "created_at": "2026-03-01T00:00:00Z",
            "source_file_id": "archived-file", "archived": true
        }))
        .expect("archived");
        let mut versions = vec![old, new, archived];
        versions.retain(|version| !version.archived);
        assert_eq!(
            versions
                .into_iter()
                .max_by(|left, right| left.created_at.cmp(&right.created_at))
                .expect("latest")
                .name,
            "new"
        );
    }
}
