//! Safe workspace target resolution for API clients.
//!
//! Mirrors the CLI resolver (`crates/libredev-cli/src/resolution.rs`) and the
//! Go SDK's `ResolveWorkspace` contract:
//!
//! * `owner/name` resolves within the named owner's workspaces.
//! * A bare name defaults the owner to the caller (`owner=me`), so a shared
//!   same-named workspace belonging to someone else is never selected.
//! * Resolution is bounded: one `GET /workspaces?owner=...&name=...&limit=2`
//!   with server-side filters, then the returned rows' identity is verified
//!   case-insensitively. Pagination is never scanned. A self-scoped name
//!   candidate additionally requires at most one `GET /users/me` read to
//!   establish the caller's identity; explicit non-me owners, empty/mismatched
//!   or owner-username-less pages, and successful UUID reads do not need it.
//!   Any case-insensitive `owner=me`, including explicit `me/name` and
//!   `ME/name`, remains self-scoped and fail-closed.
//! * A UUID-shaped reference attempts `GET /workspaces/{id}` first and only
//!   retries as a name after a `404` *and* when the reference satisfies the
//!   server's workspace-name rules (`^[a-z][a-z0-9-]{0,63}$` allows
//!   UUID-shaped names). Every non-404 failure — including authorization
//!   denials the server reports — surfaces unchanged.
//!
//! Built exclusively on the existing public primitives ([`Client::workspace`],
//! [`Client::workspaces`], and [`Client::me`]); no server route or
//! `endpoints.rs` change is required.

use thiserror::Error;

use crate::endpoints::{Cursor, ListWorkspacesQuery};
use crate::types::{self, Id};
use crate::Client;

/// Owner filter value the server resolves to the authenticated caller.
pub const OWNER_SELF: &str = "me";

/// Why a workspace reference could not be resolved.
#[derive(Debug, Error)]
pub enum WorkspaceResolutionError {
    /// The reference is not a valid `name` or `owner/name` identifier.
    #[error("invalid workspace reference {0:?}: expected `name` or `owner/name`")]
    InvalidReference(String),
    /// No workspace matches the reference under the resolved owner.
    #[error("no workspace {0:?} found for the requested owner")]
    NotFound(String),
    /// More than one workspace matches; only an id targets unambiguously.
    #[error("multiple workspaces match {0:?}; resolve by workspace id instead")]
    Ambiguous(String),
    /// Transport or API failure that must surface unchanged.
    #[error(transparent)]
    Api(#[from] crate::Error),
}

/// Reference shape the server accepts for workspace names
/// (`^[a-z][a-z0-9-]{0,63}$`), which intentionally includes UUID-shaped
/// names such as `aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa`.
#[must_use]
pub fn is_workspace_name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value.starts_with(|c: char| c.is_ascii_lowercase())
        && value
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

/// Split a workspace reference into `(owner, name)`. A bare name defaults
/// the owner to [`OWNER_SELF`]; exactly one `owner/name` separator is
/// accepted and both parts must be non-empty.
pub fn split_workspace_reference(
    reference: &str,
) -> Result<(String, String), WorkspaceResolutionError> {
    match reference.split('/').collect::<Vec<_>>().as_slice() {
        [name] if !name.is_empty() => Ok((OWNER_SELF.to_owned(), (*name).to_owned())),
        [owner, name] if !owner.is_empty() && !name.is_empty() => {
            Ok(((*owner).to_owned(), (*name).to_owned()))
        }
        _ => Err(WorkspaceResolutionError::InvalidReference(
            reference.to_owned(),
        )),
    }
}

fn is_not_found(error: &crate::Error) -> bool {
    matches!(error, crate::Error::Api { status: 404, .. })
}

/// Typed workspace rows always carry owner id and username, so require both to
/// agree with the current user. This rejects foreign and internally
/// inconsistent rows rather than trusting whichever field happens to match.
fn workspace_owned_by_current_user(workspace: &types::Workspace, me: &types::User) -> bool {
    workspace.owner.id == me.id && workspace.owner.username.eq_ignore_ascii_case(&me.username)
}

fn malformed_identity(message: &'static str) -> WorkspaceResolutionError {
    WorkspaceResolutionError::Api(crate::Error::Decode(serde_json::Error::io(
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("malformed current-user response: {message}"),
        ),
    )))
}

/// Resolve a workspace reference (id, `owner/name`, or bare name) to the
/// full workspace view, using bounded filtered reads as documented above.
/// A candidate for any case-insensitive `owner=me` (including an explicit
/// `me/name` or `ME/name`) with an owner username uses one cached [`Client::me`]
/// answer for the whole page. Explicit non-me owners do not fetch identity.
/// Identity transport/decode failures surface as
/// [`WorkspaceResolutionError::Api`].
pub async fn resolve_workspace(
    client: &Client,
    reference: &str,
) -> Result<types::Workspace, WorkspaceResolutionError> {
    if let Ok(id) = reference.parse::<Id>() {
        match client.workspace(id).await {
            Ok(workspace) => return Ok(workspace),
            Err(error) if is_not_found(&error) => {
                // Workspace names may be UUID-shaped: retry as a name only
                // when the reference could legally be one. Otherwise the id
                // read's 404 (RBAC existence hiding included) is the honest
                // answer.
                if !is_workspace_name(reference) {
                    return Err(WorkspaceResolutionError::Api(error));
                }
            }
            Err(error) => return Err(WorkspaceResolutionError::Api(error)),
        }
    }
    let (owner, name) = split_workspace_reference(reference)?;
    let query = ListWorkspacesQuery {
        cursor: Cursor {
            limit: Some(2),
            after: None,
        },
        owner: Some(owner.clone()),
        name: Some(name.clone()),
        favorites: None,
        has_external_agent: None,
    };
    let page = client.workspaces(&query).await?;
    let self_owner = owner.eq_ignore_ascii_case(OWNER_SELF);
    let needs_current_user = self_owner && page.items.iter().any(|workspace| {
        workspace.name.eq_ignore_ascii_case(&name) && !workspace.owner.username.is_empty()
    });
    // A workspace row alone cannot prove that its owner is the authenticated
    // caller. Fetch typed identity once per resolution, only when a matching
    // row has a username verification could accept, and reuse it page-wide.
    let current_user = if needs_current_user {
        let me = client.me().await?;
        if me.username.is_empty() {
            return Err(malformed_identity("empty username"));
        }
        Some(me)
    } else {
        None
    };
    let mut matches = page.items.into_iter().filter(|workspace| {
        if !workspace.name.eq_ignore_ascii_case(&name) {
            return false;
        }
        if self_owner {
            current_user
                .as_ref()
                .is_some_and(|me| workspace_owned_by_current_user(workspace, me))
        } else {
            workspace.owner.username.eq_ignore_ascii_case(&owner)
        }
    });
    let Some(workspace) = matches.next() else {
        return Err(WorkspaceResolutionError::NotFound(reference.to_owned()));
    };
    if matches.next().is_some() {
        return Err(WorkspaceResolutionError::Ambiguous(reference.to_owned()));
    }
    Ok(workspace)
}

/// Resolve a workspace reference to its id (see [`resolve_workspace`]).
pub async fn resolve_workspace_id(
    client: &Client,
    reference: &str,
) -> Result<Id, WorkspaceResolutionError> {
    Ok(resolve_workspace(client, reference).await?.id)
}
