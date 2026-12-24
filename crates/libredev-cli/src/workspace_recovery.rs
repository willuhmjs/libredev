//! Shared lookups for the workspace sharing and Terraform-state recovery
//! commands. These helpers deliberately use the existing CLI control-plane
//! trait; they do not introduce a second HTTP client or authorization path.

use anyhow::{Context as _, Result, anyhow, bail};
use serde_json::Value;

use crate::Context;
use crate::client::{self, ControlPlane};

/// The workspace fields needed by both recovery workflows.
pub(crate) struct WorkspaceDetails {
    pub id: String,
    pub name: String,
    /// False for minimal legacy detail projections that omitted `name`.
    /// State replacement checks this before using the value as confirmation.
    pub name_is_canonical: bool,
    pub organization_id: Option<String>,
    pub body: Value,
}

/// Resolve a workspace reference and fetch its canonical detail document.
/// Fetching the detail is important for state confirmation and for resolving
/// principals in the workspace's organization rather than the caller's
/// configured default organization.
pub(crate) async fn fetch_workspace(
    cp: &dyn ControlPlane,
    ctx: &Context,
    reference: &str,
) -> Result<WorkspaceDetails> {
    let id = crate::resolve_workspace_id(cp, ctx, reference).await?;
    let body = client::remote(cp, ctx, "GET", &format!("/api/v1/workspaces/{id}"), None)
        .await
        .with_context(|| format!("could not fetch workspace {reference:?}"))?;
    let canonical_name = body
        .get("name")
        .and_then(Value::as_str)
        .filter(|name| !name.is_empty())
        .map(str::to_owned);
    let name = canonical_name
        .clone()
        .unwrap_or_else(|| reference.to_owned());
    let organization_id = body
        .get("organization_id")
        .and_then(Value::as_str)
        .map(str::to_owned);
    Ok(WorkspaceDetails {
        id,
        name,
        name_is_canonical: canonical_name.is_some(),
        organization_id,
        body,
    })
}

/// Return the latest build, or find a requested build id/number in the
/// workspace's build history. Both bare arrays and the API's page envelope are
/// accepted because older control planes used different projections.
pub(crate) async fn build_for_workspace(
    cp: &dyn ControlPlane,
    ctx: &Context,
    workspace: &WorkspaceDetails,
    selected: Option<&str>,
) -> Result<Value> {
    let Some(selected) = selected else {
        return workspace
            .body
            .get("latest_build")
            .filter(|build| build.is_object())
            .cloned()
            .ok_or_else(|| anyhow!("workspace {:?} has no latest build", workspace.name));
    };

    let mut path = format!("/api/v1/workspaces/{}/builds", workspace.id);
    let mut seen_cursors = std::collections::BTreeSet::new();
    loop {
        let body = client::remote(cp, ctx, "GET", &path, None).await?;
        let rows = build_rows(&body)?;
        if let Some(build) = rows.iter().find(|build| {
            build.get("id").and_then(Value::as_str) == Some(selected)
                || build
                    .get("build_number")
                    .and_then(Value::as_i64)
                    .is_some_and(|number| number.to_string() == selected)
        }) {
            return Ok(build.clone());
        }
        let Some(cursor) = body
            .get("next_cursor")
            .and_then(Value::as_str)
            .filter(|cursor| !cursor.is_empty())
        else {
            break;
        };
        if !seen_cursors.insert(cursor.to_owned()) {
            bail!("workspace builds endpoint returned a repeated pagination cursor");
        }
        path = format!(
            "/api/v1/workspaces/{}/builds?after={}",
            workspace.id,
            url::form_urlencoded::byte_serialize(cursor.as_bytes()).collect::<String>()
        );
    }
    bail!(
        "workspace {:?} has no build matching {selected:?}",
        workspace.name
    )
}

fn build_rows(body: &Value) -> Result<&[Value]> {
    if let Some(rows) = body.as_array() {
        return Ok(rows);
    }
    for key in ["items", "builds"] {
        if let Some(rows) = body.get(key).and_then(Value::as_array) {
            return Ok(rows);
        }
    }
    bail!("workspace builds endpoint returned a malformed response")
}

/// Extract a build id without accepting a missing/empty identifier.
pub(crate) fn build_id(build: &Value) -> Result<&str> {
    build
        .get("id")
        .and_then(Value::as_str)
        .filter(|id| !id.is_empty())
        .ok_or_else(|| anyhow!("workspace build response carries no id"))
}
