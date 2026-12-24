//! Raw Terraform state recovery commands.
//!
//! The state endpoint returns an envelope containing `state_base64`; printing
//! that envelope (or its parsed `state` member) would expose metadata instead
//! of the bytes needed for a repair. This module always decodes the raw bytes
//! for pull and always base64-encodes them for either replacement API.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context as _, Result, anyhow, bail};
use base64::Engine as _;
use serde_json::{Value, json};

use crate::cli::StateCommand;
use crate::client::ControlPlane;
use crate::workspace_recovery::{WorkspaceDetails, build_for_workspace, build_id, fetch_workspace};
use crate::{Context, EXIT_OK};

const STATE_RESPONSE_MAX_BYTES: usize = 16 * 1024 * 1024;
const STATE_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_REASON_CHARS: usize = 512;

/// Run the reference-style `state pull|push` command group.
pub(crate) async fn run(
    action: StateCommand,
    cp: &dyn ControlPlane,
    ctx: &Context,
    input: &mut dyn Read,
    input_is_terminal: bool,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> Result<i32> {
    match action {
        StateCommand::Pull {
            workspace,
            file,
            build,
        } => pull(&workspace, file.as_deref(), build.as_deref(), cp, ctx, out).await,
        StateCommand::Push {
            workspace,
            file,
            build,
            no_build,
            confirm,
            reason,
        } => {
            push(
                PushOptions {
                    workspace: &workspace,
                    file: &file,
                    build: build.as_deref(),
                    no_build,
                    confirm: confirm.as_deref(),
                    reason: reason.as_deref(),
                },
                cp,
                ctx,
                input,
                input_is_terminal,
                out,
                err,
            )
            .await
        }
    }
}

/// Run the existing `ws state <workspace> [pull|push] [file]` form. The
/// legacy positional file fallback keeps `ws state <workspace> <file>` useful
/// while the explicit action remains preferred in new scripts.
#[expect(
    clippy::too_many_arguments,
    reason = "legacy state fields cross the dispatch boundary together"
)]
pub(crate) async fn run_legacy(
    workspace: &str,
    action: Option<String>,
    file: Option<PathBuf>,
    build: Option<String>,
    no_build: bool,
    confirm: Option<String>,
    reason: Option<String>,
    cp: &dyn ControlPlane,
    ctx: &Context,
    input: &mut dyn Read,
    input_is_terminal: bool,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> Result<i32> {
    // Accept both `ws state <workspace> pull|push ...` (the original CLI
    // shape) and `ws state pull|push <workspace> ...` (the Coder shape).
    let (workspace, action, file) = match (workspace, action.as_deref()) {
        ("pull" | "push", Some(target)) if !matches!(target, "pull" | "push") => {
            (target.to_owned(), Some(workspace.to_owned()), file)
        }
        ("pull" | "push", None) => {
            bail!("state {workspace} requires a workspace");
        }
        _ => (workspace.to_owned(), action.clone(), file),
    };
    let (action, file) = match action.as_deref() {
        None | Some("pull") => ("pull", file),
        Some("push") => ("push", file),
        Some(path) if file.is_none() => ("pull", Some(PathBuf::from(path))),
        Some(other) => bail!("unknown state action {other:?}; expected pull or push"),
    };
    if action == "pull" {
        if no_build || confirm.is_some() || reason.is_some() {
            bail!("--no-build, --confirm, and --reason are only valid with state push");
        }
        return pull(&workspace, file.as_deref(), build.as_deref(), cp, ctx, out).await;
    }
    let file = file.ok_or_else(|| anyhow!("state push requires an input file or - for stdin"))?;
    push(
        PushOptions {
            workspace: &workspace,
            file: &file,
            build: build.as_deref(),
            no_build,
            confirm: confirm.as_deref(),
            reason: reason.as_deref(),
        },
        cp,
        ctx,
        input,
        input_is_terminal,
        out,
        err,
    )
    .await
}

async fn pull(
    workspace: &str,
    file: Option<&Path>,
    selected_build: Option<&str>,
    cp: &dyn ControlPlane,
    ctx: &Context,
    out: &mut dyn Write,
) -> Result<i32> {
    let workspace = fetch_workspace(cp, ctx, workspace).await?;
    let build = build_for_workspace(cp, ctx, &workspace, selected_build).await?;
    let id = build_id(&build)?;
    let response = cp
        .get_bytes(
            ctx,
            &format!("/api/v1/builds/{id}/state"),
            STATE_RESPONSE_MAX_BYTES,
            STATE_REQUEST_TIMEOUT,
        )
        .await?;
    let state = decode_state_response(response)?;
    match file {
        None => out.write_all(&state)?,
        Some(path) if path.as_os_str() == "-" => out.write_all(&state)?,
        Some(path) => write_state_file(path, &state)?,
    }
    Ok(EXIT_OK)
}

struct PushOptions<'a> {
    workspace: &'a str,
    file: &'a Path,
    build: Option<&'a str>,
    no_build: bool,
    confirm: Option<&'a str>,
    reason: Option<&'a str>,
}

async fn push(
    options: PushOptions<'_>,
    cp: &dyn ControlPlane,
    ctx: &Context,
    input: &mut dyn Read,
    input_is_terminal: bool,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> Result<i32> {
    // Validate all local inputs before making a mutation or reading a state
    // file. In particular, an empty audit reason must never result in a PUT.
    let reason = validate_reason(options.reason, options.no_build)?;
    if !options.no_build && options.reason.is_some() {
        bail!("--reason requires --no-build; create-build has no audit-reason field");
    }
    if options.no_build && options.confirm.is_none() {
        if options.file.as_os_str() == "-" {
            bail!("--confirm is required when state is read from stdin");
        }
        if !input_is_terminal {
            bail!(
                "state push --no-build requires --confirm <workspace-name> when no interactive prompt is available"
            );
        }
    }

    let workspace = fetch_workspace(cp, ctx, options.workspace).await?;
    let build = build_for_workspace(cp, ctx, &workspace, options.build).await?;
    let confirmed = if options.no_build {
        Some(confirm_workspace(
            &workspace,
            options.confirm,
            input,
            input_is_terminal,
            err,
        )?)
    } else {
        // A supplied confirmation is still checked on the build path. The
        // create-build API itself does not require or accept a confirm field.
        if let Some(confirmation) = options.confirm
            && (!workspace.name_is_canonical || confirmation != workspace.name)
        {
            bail!(
                "confirmation did not match workspace {:?}; state was not pushed",
                workspace.name
            );
        }
        None
    };

    let state = read_state(options.file, input)?;
    let encoded = base64::engine::general_purpose::STANDARD.encode(&state);
    if options.no_build {
        let build_id = build_id(&build)?.to_owned();
        let reason = reason.ok_or_else(|| anyhow!("an audit reason is required"))?;
        let body = json!({
            "confirm": confirmed.ok_or_else(|| anyhow!("workspace confirmation is required"))?,
            "reason": reason,
            "state": encoded,
        });
        crate::client::remote(
            cp,
            ctx,
            "PUT",
            &format!("/api/v1/builds/{build_id}/state"),
            Some(body),
        )
        .await
        .context("could not replace provisioner state")?;
        writeln!(out, "State updated successfully.")?;
        return Ok(EXIT_OK);
    }

    let mut body = json!({
        "transition": build.get("transition").and_then(Value::as_str).unwrap_or("start"),
        "dry_run": false,
        "orphan": false,
        "state": encoded,
    });
    if let Some(version) = build.get("template_version_id").and_then(Value::as_str) {
        body["template_version_id"] = Value::String(version.to_owned());
    }
    let response = crate::client::remote(
        cp,
        ctx,
        "POST",
        &format!("/api/v1/workspaces/{}/builds", workspace.id),
        Some(body),
    )
    .await
    .context("could not trigger a workspace build with the supplied state")?;
    if let Some(id) = response.get("id").and_then(Value::as_str) {
        writeln!(out, "Build {id} created")?;
    } else {
        writeln!(out, "State push triggered a workspace build.")?;
    }
    Ok(EXIT_OK)
}

fn validate_reason(reason: Option<&str>, required: bool) -> Result<Option<String>> {
    match reason {
        None if required => bail!("state push --no-build requires --reason for the audit log"),
        None => Ok(None),
        Some(raw) => {
            let reason = raw.trim();
            if reason.is_empty() {
                bail!("state replacement audit reason must not be empty");
            }
            if reason.chars().count() > MAX_REASON_CHARS {
                bail!("state replacement audit reason exceeds {MAX_REASON_CHARS} characters");
            }
            Ok(Some(reason.to_owned()))
        }
    }
}

fn confirm_workspace(
    workspace: &WorkspaceDetails,
    confirmation: Option<&str>,
    input: &mut dyn Read,
    input_is_terminal: bool,
    err: &mut dyn Write,
) -> Result<String> {
    if !workspace.name_is_canonical {
        bail!(
            "workspace {:?} lookup returned no name; state cannot be confirmed",
            workspace.id
        );
    }
    let confirmation = if let Some(confirmation) = confirmation {
        confirmation.to_owned()
    } else {
        if !input_is_terminal {
            bail!(
                "state push --no-build requires --confirm <workspace-name> when no interactive prompt is available"
            );
        }
        write!(
            err,
            "Replace provisioner state for workspace {}. Type the workspace name to confirm: ",
            workspace.name
        )?;
        err.flush()?;
        read_line(input)?
    };
    if confirmation != workspace.name {
        bail!(
            "confirmation did not match workspace {:?}; state was not replaced",
            workspace.name
        );
    }
    Ok(workspace.name.clone())
}

fn read_line(input: &mut dyn Read) -> Result<String> {
    let mut line = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        let read = input.read(&mut byte)?;
        if read == 0 || byte[0] == b'\n' {
            break;
        }
        line.push(byte[0]);
    }
    if line.last() == Some(&b'\r') {
        line.pop();
    }
    String::from_utf8(line).context("workspace confirmation is not UTF-8")
}

fn read_state(file: &Path, input: &mut dyn Read) -> Result<Vec<u8>> {
    if file.as_os_str() == "-" {
        let mut state = Vec::new();
        input
            .read_to_end(&mut state)
            .context("could not read Terraform state from stdin")?;
        return Ok(state);
    }
    std::fs::read(file)
        .with_context(|| format!("could not read Terraform state {}", file.display()))
}

fn write_state_file(path: &Path, state: &[u8]) -> Result<()> {
    std::fs::write(path, state)
        .with_context(|| format!("could not write Terraform state {}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
            .with_context(|| format!("could not secure Terraform state {}", path.display()))?;
    }
    Ok(())
}

/// Decode the raw state from the current envelope. A raw JSON/non-JSON payload
/// is also accepted for compatibility with older control planes; a metadata
/// envelope without `state_base64` is rejected rather than printed as state.
fn decode_state_response(response: Vec<u8>) -> Result<Vec<u8>> {
    let Ok(value) = serde_json::from_slice::<Value>(&response) else {
        return Ok(response);
    };
    let is_envelope = value.as_object().is_some_and(|object| {
        [
            "state_base64",
            "state",
            "build_id",
            "workspace_id",
            "size_bytes",
            "sha256",
            "corrupted",
        ]
        .iter()
        .any(|key| object.contains_key(*key))
    });
    if !is_envelope {
        return Ok(response);
    }
    let encoded = value
        .get("state_base64")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("state response did not contain raw state_base64 bytes"))?;
    base64::engine::general_purpose::STANDARD
        .decode(encoded)
        .map_err(|error| anyhow!("state response contained invalid base64: {error}"))
}
