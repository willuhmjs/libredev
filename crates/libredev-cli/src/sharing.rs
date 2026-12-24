//! Workspace sharing commands backed by the existing row-level permissions
//! API. The server remains responsible for authorization and for auditing
//! every mutation; this module only resolves principals and renders its views.

use std::collections::BTreeSet;
use std::io::Write;

use anyhow::{Context as _, Result, anyhow, bail};
use serde_json::{Value, json};

use crate::cli::{SharingCommand, TableArgs};
use crate::client::{self, ControlPlane};
use crate::workspace_recovery::{WorkspaceDetails, fetch_workspace};
use crate::{Context, EXIT_OK};

const DEFAULT_ACTIONS: &[&str] = &["read", "connect"];
const ALL_ACTIONS: &[&str] = &["read", "connect", "start", "stop", "update", "delete"];
const GRANTABLE_ACTIONS: &[&str] = ALL_ACTIONS;

/// Run the reference-style `sharing status|add|remove` command group.
pub(crate) async fn run(
    action: SharingCommand,
    cp: &dyn ControlPlane,
    ctx: &Context,
    out: &mut dyn Write,
) -> Result<i32> {
    match action {
        SharingCommand::Status { workspace, table } => {
            status(&workspace, table, cp, ctx, out).await
        }
        SharingCommand::Add {
            workspace,
            user,
            group,
            action,
            table,
        } => {
            mutate(
                &workspace, &user, &group, &action, false, table, cp, ctx, out,
            )
            .await
        }
        SharingCommand::Remove {
            workspace,
            user,
            group,
            action,
            table,
        } => {
            mutate(
                &workspace, &user, &group, &action, true, table, cp, ctx, out,
            )
            .await
        }
    }
}

/// Run the pre-existing `ws share` spelling as add/remove.
#[expect(
    clippy::too_many_arguments,
    reason = "legacy command fields stay together at the dispatch boundary"
)]
pub(crate) async fn run_legacy(
    workspace: &str,
    users: &[String],
    groups: &[String],
    actions: &[String],
    remove: bool,
    table: TableArgs,
    cp: &dyn ControlPlane,
    ctx: &Context,
    out: &mut dyn Write,
) -> Result<i32> {
    mutate(
        workspace, users, groups, actions, remove, table, cp, ctx, out,
    )
    .await
}

async fn status(
    workspace: &str,
    table: TableArgs,
    cp: &dyn ControlPlane,
    ctx: &Context,
    out: &mut dyn Write,
) -> Result<i32> {
    let workspace = fetch_workspace(cp, ctx, workspace).await?;
    let body = permissions_view(cp, ctx, &workspace).await?;
    print_permissions(&body, &table, out)?;
    Ok(EXIT_OK)
}

#[expect(
    clippy::too_many_arguments,
    reason = "one arm per sharing mutation shape"
)]
async fn mutate(
    workspace: &str,
    users: &[String],
    groups: &[String],
    actions: &[String],
    remove: bool,
    table: TableArgs,
    cp: &dyn ControlPlane,
    ctx: &Context,
    out: &mut dyn Write,
) -> Result<i32> {
    if users.is_empty() && groups.is_empty() {
        bail!("at least one --user or --group must be provided");
    }
    let requested_actions = parse_actions(actions)?;
    let principals = parse_principals(users, groups)?;
    let workspace = fetch_workspace(cp, ctx, workspace).await?;
    let organization_id = workspace.organization_id.as_deref().ok_or_else(|| {
        anyhow!(
            "workspace {:?} lookup returned no organization_id; cannot resolve sharing principals",
            workspace.name
        )
    })?;

    let mut seen = BTreeSet::new();
    let mut last_view = None;
    for principal in principals {
        let (name, role) = split_role(&principal.reference);
        if role.is_some() && !requested_actions.is_empty() {
            bail!(
                "principal {:?} uses a role suffix; use either the suffix or --action, not both",
                principal.reference
            );
        }
        let principal_id = match principal.kind {
            PrincipalKind::User => resolve_user(cp, ctx, organization_id, name).await?,
            PrincipalKind::Group => resolve_group(cp, ctx, organization_id, name).await?,
        };
        if !seen.insert((principal.kind, principal_id.clone())) {
            continue;
        }

        let actions = if remove {
            if requested_actions.is_empty() {
                None
            } else {
                Some(requested_actions.clone())
            }
        } else if !requested_actions.is_empty() {
            Some(requested_actions.clone())
        } else {
            Some(actions_for_role(role, false)?)
        };
        let mut body = json!({
            "principal_type": principal.kind.as_str(),
            "principal_id": principal_id,
        });
        if let Some(actions) = actions {
            body["actions"] = json!(actions);
        }
        let method = if remove { "DELETE" } else { "PUT" };
        let path = format!("/api/v1/workspaces/{}/permissions", workspace.id);
        let view = client::remote(cp, ctx, method, &path, Some(body))
            .await
            .with_context(|| {
                format!(
                    "could not {} workspace permission for {name}",
                    if remove { "revoke" } else { "grant" }
                )
            })?;
        last_view = Some(if view.is_null() || view.get("grants").is_none() {
            permissions_view(cp, ctx, &workspace).await?
        } else {
            view
        });
    }

    let view = last_view.ok_or_else(|| anyhow!("no workspace permission was changed"))?;
    print_permissions(&view, &table, out)?;
    Ok(EXIT_OK)
}

async fn permissions_view(
    cp: &dyn ControlPlane,
    ctx: &Context,
    workspace: &WorkspaceDetails,
) -> Result<Value> {
    client::remote(
        cp,
        ctx,
        "GET",
        &format!("/api/v1/workspaces/{}/permissions", workspace.id),
        None,
    )
    .await
}

fn print_permissions(body: &Value, table: &TableArgs, out: &mut dyn Write) -> Result<()> {
    if table.output == crate::cli::OutputFormat::Json {
        writeln!(out, "{}", serde_json::to_string_pretty(body)?)?;
        return Ok(());
    }
    let grants = body
        .get("grants")
        .and_then(Value::as_array)
        .ok_or_else(|| anyhow!("permissions response returned no grants array"))?;
    write!(
        out,
        "{}",
        crate::render_table(&Value::Array(grants.clone()), &table.column)?
    )?;
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum PrincipalKind {
    User,
    Group,
}

impl PrincipalKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::User => "user",
            Self::Group => "group",
        }
    }
}

#[derive(Debug)]
struct Principal {
    kind: PrincipalKind,
    reference: String,
}

fn parse_principals(users: &[String], groups: &[String]) -> Result<Vec<Principal>> {
    let mut principals = Vec::new();
    for (kind, references) in [(PrincipalKind::User, users), (PrincipalKind::Group, groups)] {
        for reference in references {
            if reference.trim().is_empty() {
                bail!("sharing principal names must not be empty");
            }
            principals.push(Principal {
                kind,
                reference: reference.clone(),
            });
        }
    }
    Ok(principals)
}

/// Accept the Coder CLI's optional `:use`, `:admin`, and `:deleted` suffixes
/// while keeping the wire API action-based. Unknown colons remain part of the
/// name and are resolved normally (and therefore produce a useful lookup error).
fn split_role(reference: &str) -> (&str, Option<&str>) {
    if let Some((name, role)) = reference.rsplit_once(':')
        && matches!(role, "use" | "admin" | "deleted")
    {
        return (name, Some(role));
    }
    (reference, None)
}

fn actions_for_role(role: Option<&str>, remove: bool) -> Result<Vec<String>> {
    let actions: &[&str] = match role {
        None | Some("use") => DEFAULT_ACTIONS,
        Some("admin") => ALL_ACTIONS,
        Some("deleted") if remove => return Ok(Vec::new()),
        Some("deleted") => {
            bail!("the deleted role is only valid when revoking access")
        }
        Some(other) => bail!("invalid sharing role {other:?}"),
    };
    Ok(actions.iter().map(|action| (*action).to_owned()).collect())
}

fn parse_actions(raw: &[String]) -> Result<Vec<String>> {
    let mut actions = Vec::new();
    for action in raw.iter().flat_map(|value| value.split(',')) {
        let action = action.trim();
        if action.is_empty() {
            continue;
        }
        if !GRANTABLE_ACTIONS.contains(&action) {
            bail!(
                "invalid workspace sharing action {action:?}; expected one of {}",
                GRANTABLE_ACTIONS.join(", ")
            );
        }
        if !actions.iter().any(|existing| existing == action) {
            actions.push(action.to_owned());
        }
    }
    Ok(actions)
}

async fn resolve_user(
    cp: &dyn ControlPlane,
    ctx: &Context,
    organization_id: &str,
    username: &str,
) -> Result<String> {
    if uuid::Uuid::parse_str(username).is_ok() {
        return Ok(username.to_owned());
    }
    let path = format!("/api/v1/organizations/{organization_id}/members");
    let rows = list_all(cp, ctx, &path, "members").await?;
    for member in rows {
        let user = member.get("user").unwrap_or(&member);
        let matches = user.get("username").and_then(Value::as_str) == Some(username);
        if !matches {
            continue;
        }
        let id = user
            .get("id")
            .and_then(Value::as_str)
            .or_else(|| member.get("user_id").and_then(Value::as_str))
            .or_else(|| member.get("id").and_then(Value::as_str));
        if let Some(id) = id {
            return Ok(id.to_owned());
        }
        bail!("organization member {username:?} response carries no user id");
    }
    bail!("could not find user {username:?} in organization {organization_id}")
}

async fn resolve_group(
    cp: &dyn ControlPlane,
    ctx: &Context,
    organization_id: &str,
    name: &str,
) -> Result<String> {
    if uuid::Uuid::parse_str(name).is_ok() {
        return Ok(name.to_owned());
    }
    let path = format!("/api/v1/organizations/{organization_id}/groups");
    let rows = list_all(cp, ctx, &path, "groups").await?;
    for group in rows {
        if group.get("name").and_then(Value::as_str) == Some(name)
            && let Some(id) = group.get("id").and_then(Value::as_str)
        {
            return Ok(id.to_owned());
        }
    }
    bail!("could not find group {name:?} in organization {organization_id}")
}

/// Fetch all pages of a small principal catalog. Cursor handling mirrors the
/// existing CLI resolvers and rejects malformed/repeated cursors rather than
/// silently returning a partial sharing target list.
async fn list_all(
    cp: &dyn ControlPlane,
    ctx: &Context,
    path: &str,
    collection: &str,
) -> Result<Vec<Value>> {
    let mut rows = Vec::new();
    let mut next_path = path.to_owned();
    let mut seen_cursors = BTreeSet::new();
    loop {
        let body = client::remote(cp, ctx, "GET", &next_path, None).await?;
        rows.extend(list_rows(&body, collection)?.iter().cloned());
        let Some(cursor) = body
            .get("next_cursor")
            .and_then(Value::as_str)
            .filter(|cursor| !cursor.is_empty())
        else {
            break;
        };
        if !seen_cursors.insert(cursor.to_owned()) {
            bail!("{collection} endpoint returned a repeated pagination cursor");
        }
        next_path = format!(
            "{path}?{}",
            url::form_urlencoded::Serializer::new(String::new())
                .append_pair("after", cursor)
                .finish()
        );
    }
    Ok(rows)
}

fn list_rows<'a>(body: &'a Value, collection: &str) -> Result<&'a [Value]> {
    if let Some(rows) = body.as_array() {
        return Ok(rows);
    }
    for key in ["items", collection] {
        if let Some(rows) = body.get(key).and_then(Value::as_array) {
            return Ok(rows);
        }
    }
    let mut arrays = body
        .as_object()
        .into_iter()
        .flat_map(|object| object.values())
        .filter_map(Value::as_array);
    match (arrays.next(), arrays.next()) {
        (Some(rows), None) => Ok(rows),
        _ => bail!("malformed {collection} list response: expected items"),
    }
}
