//! Shared, organization-safe target resolution for CLI references.
//!
//! Two related bugs motivated this module (reports/cli-organization-safe-
//! resolution.md):
//!
//! * Template names are only unique per organization — the baseline schema's
//!   live uniqueness index is `(organization_id, lower(name))` — so an
//!   unscoped `GET /api/v1/templates` first-match could silently target a
//!   same-named template in another organization. The template resolver here
//!   always scopes the lookup to the configured/default organization, never
//!   falls back to another organization, and requires exactly one
//!   case-insensitive name match. Explicit ids stay direct-id operations.
//!
//! * Workspace references accept bare names and UUID-shaped names (the
//!   server allows `^[a-z][a-z0-9-]{0,63}$`, which includes dashed UUID
//!   shapes). The workspace resolver here parses `owner/name`, defaults bare
//!   names to `owner=me` (mirroring the Go SDK's `ResolveWorkspace`), issues
//!   one bounded `GET /workspaces?owner=...&name=...&limit=2`, and verifies
//!   the returned row's identity instead of scanning every visible page. A
//!   self-scoped name candidate additionally requires at most one bounded
//!   `GET /users/me` read to establish the caller's identity.
//!   UUID-shaped references attempt an id read first and only retry as a
//!   name after a `404` *and* when the reference is a valid workspace name;
//!   every non-404 failure is preserved verbatim.

use std::time::Duration;

use anyhow::Result;
use serde_json::{Value, json};
use thiserror::Error;

use crate::client::{self, ClientError, ControlPlane};
use crate::{Context, is_uuid, list_rows, workspace_owner_name};

/// Owner filter value the server resolves to the authenticated caller.
pub(crate) const WORKSPACE_OWNER_SELF: &str = "me";

/// Failures resolving a workspace reference. `Failed` keeps the original
/// [`ClientError`] so transport/API classification (and authorization-denial
/// detection on the error chain) survives resolution.
#[derive(Debug, Error)]
pub(crate) enum WorkspaceResolutionError {
    /// The reference is not a valid `name` or `owner/name` identifier.
    #[error("{0}")]
    Invalid(String),
    /// No workspace matches the reference under the resolved owner.
    #[error("{0}")]
    NotFound(String),
    /// More than one workspace matches; only an id targets unambiguously.
    #[error("{0}")]
    Ambiguous(String),
    /// A bounded read failed before decoding (transport timeout/size); the
    /// support-bundle path reports these as plain messages.
    #[error("{0}")]
    Unavailable(String),
    /// Transport or API failure that must surface unchanged.
    #[error(transparent)]
    Failed(ClientError),
}

/// Reference shape the server accepts for workspace names
/// (`^[a-z][a-z0-9-]{0,63}$`, `workspaces::validate_workspace_name`).
pub(crate) fn is_workspace_name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value.starts_with(|c: char| c.is_ascii_lowercase())
        && value
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

/// Split a workspace reference into `(owner, name)`. A bare name defaults
/// the owner to the caller (`me`); exactly one `owner/name` separator is
/// accepted and both parts must be non-empty.
pub(crate) fn split_workspace_reference(
    reference: &str,
) -> std::result::Result<(String, String), WorkspaceResolutionError> {
    match reference.split('/').collect::<Vec<_>>().as_slice() {
        [name] if !name.is_empty() => Ok((WORKSPACE_OWNER_SELF.to_owned(), (*name).to_owned())),
        [owner, name] if !owner.is_empty() && !name.is_empty() => {
            Ok(((*owner).to_owned(), (*name).to_owned()))
        }
        _ => Err(WorkspaceResolutionError::Invalid(format!(
            "invalid workspace reference {reference:?}: expected `name` or `owner/name`"
        ))),
    }
}

/// How resolution reads the control plane. Normal commands use the plain
/// JSON helper; support bundles keep their bounded byte/timeout budget so a
/// hostile endpoint cannot make collection allocate without limit.
#[derive(Clone, Copy)]
enum Fetch {
    Plain,
    Bounded {
        max_bytes: usize,
        timeout: Duration,
    },
}

async fn read_json(
    cp: &dyn ControlPlane,
    ctx: &Context,
    path: &str,
    fetch: Fetch,
) -> std::result::Result<Value, WorkspaceResolutionError> {
    match fetch {
        Fetch::Plain => cp.get(ctx, path).await.map_err(WorkspaceResolutionError::Failed),
        Fetch::Bounded {
            max_bytes,
            timeout,
        } => {
            let bytes = match tokio::time::timeout(
                timeout,
                cp.get_bytes(ctx, path, max_bytes, timeout),
            )
            .await
            {
                Ok(Ok(bytes)) => bytes,
                Ok(Err(error)) => {
                    return Err(WorkspaceResolutionError::Failed(error));
                }
                Err(_) => {
                    return Err(WorkspaceResolutionError::Unavailable(format!(
                        "request timed out after {}s",
                        timeout.as_secs()
                    )));
                }
            };
            if bytes.is_empty() {
                return Ok(Value::Null);
            }
            serde_json::from_slice(&bytes).map_err(|error| {
                WorkspaceResolutionError::Unavailable(format!("invalid JSON response: {error}"))
            })
        }
    }
}

/// Read the authenticated user's typed identity through the same plain or
/// bounded transport as the workspace lookup. The caller caches this value for
/// the whole resolution, so a page never causes one identity request per row.
async fn read_current_user(
    cp: &dyn ControlPlane,
    ctx: &Context,
    fetch: Fetch,
) -> std::result::Result<client::Whoami, WorkspaceResolutionError> {
    let me = match fetch {
        Fetch::Plain => client::whoami(cp, ctx).await.map_err(|error| {
            match error.downcast::<ClientError>() {
                Ok(error) => WorkspaceResolutionError::Failed(error),
                Err(error) => WorkspaceResolutionError::Unavailable(error.to_string()),
            }
        })?,
        Fetch::Bounded { .. } => {
            // `client::whoami` intentionally uses the plain JSON helper. Keep
            // the support bundle's byte/timeout ceiling by decoding its existing
            // typed response through `read_json` instead.
            let body = read_json(cp, ctx, "/api/v1/users/me", fetch).await?;
            serde_json::from_value(body).map_err(|error| {
                WorkspaceResolutionError::Failed(ClientError::Unreachable(format!(
                    "malformed /users/me response: {error}"
                )))
            })?
        }
    };
    if me.username.is_empty() {
        return Err(WorkspaceResolutionError::Failed(ClientError::Unreachable(
            "malformed /users/me response: empty username".to_owned(),
        )));
    }
    Ok(me)
}

#[derive(Clone, Copy)]
enum OwnerField<'a> {
    Missing,
    Value(&'a str),
    Invalid,
}

impl<'a> OwnerField<'a> {
    fn value(self) -> Option<&'a str> {
        match self {
            Self::Value(value) => Some(value),
            Self::Missing | Self::Invalid => None,
        }
    }
}

/// Empty and null optional fields retain their historic meaning of "not
/// supplied". A present value of the wrong type is invalid, not a missing field
/// that a duplicate projection could mask.
fn owner_field<'a>(row: Option<&'a Value>, key: &str) -> OwnerField<'a> {
    match row.and_then(|row| row.get(key)) {
        None | Some(Value::Null) => OwnerField::Missing,
        Some(Value::String(value)) if value.is_empty() => OwnerField::Missing,
        Some(Value::String(value)) => OwnerField::Value(value),
        Some(_) => OwnerField::Invalid,
    }
}

fn nested_owner_field<'a>(row: &'a Value, key: &str) -> OwnerField<'a> {
    match row.get("owner") {
        None | Some(Value::Null) => OwnerField::Missing,
        Some(Value::Object(_)) => owner_field(row.get("owner"), key),
        Some(_) => OwnerField::Invalid,
    }
}

/// Return both supplied owner usernames without giving either projection
/// precedence. Display names are deliberately not identities.
fn workspace_self_usernames(row: &Value) -> [OwnerField<'_>; 2] {
    [
        owner_field(Some(row), "owner_name"),
        nested_owner_field(row, "username"),
    ]
}

/// Return both supplied owner ids without giving either projection precedence.
fn workspace_self_ids(row: &Value) -> [OwnerField<'_>; 2] {
    [
        owner_field(Some(row), "owner_id"),
        nested_owner_field(row, "id"),
    ]
}

/// Verify a self-scoped row against the authenticated identity. Current rows
/// carry nested owner metadata; older projections may carry only flat fields.
/// Every supplied username and id must agree with the current identity, which
/// also makes flat/nested conflicts impossible to mask. At least one username
/// is required; an id or display name alone is insufficient. If a row supplies
/// an id, the current-identity response must supply one too so it can be
/// checked rather than ignored. Explicit non-me owners retain their historic
/// matching rules.
fn workspace_owned_by_current_user(row: &Value, me: &client::Whoami) -> bool {
    let username_fields = workspace_self_usernames(row);
    if username_fields
        .iter()
        .any(|field| matches!(field, OwnerField::Invalid))
    {
        return false;
    }
    let mut usernames = username_fields.into_iter().filter_map(OwnerField::value);
    let Some(first_username) = usernames.next() else {
        return false;
    };
    if !first_username.eq_ignore_ascii_case(&me.username)
        || usernames.any(|username| !username.eq_ignore_ascii_case(&me.username))
    {
        return false;
    }

    let id_fields = workspace_self_ids(row);
    if id_fields
        .iter()
        .any(|field| matches!(field, OwnerField::Invalid))
    {
        return false;
    }
    let mut ids = id_fields.into_iter().filter_map(OwnerField::value);
    let Some(first_id) = ids.next() else {
        return true;
    };
    let Some(current_id) = me.id.as_deref().filter(|id| !id.is_empty()) else {
        return false;
    };
    first_id.eq_ignore_ascii_case(current_id)
        && ids.all(|id| id.eq_ignore_ascii_case(current_id))
}

/// Resolve one workspace reference to a workspace id.
///
/// * `owner/name` resolves within the named owner's workspaces.
/// * A bare name defaults the owner to the caller (`owner=me`), matching the
///   Go SDK's `ResolveWorkspace`; it never matches another user's workspace.
/// * The lookup is one bounded page (`limit=2`) with server-side `owner` and
///   `name` filters, and the returned row's identity is re-checked locally.
///   For any case-insensitive `owner=me`, including explicit `me/name` and
///   `ME/name`, one typed `GET /users/me` read establishes the caller's
///   identity, but only when a matching row has an owner username. Explicit
///   non-me owners, empty/mismatched/unverifiable pages, and successful UUID
///   reads need no identity request. The identity read uses the same
///   plain/bounded transport.
/// * A UUID-shaped reference attempts `GET /workspaces/{id}` first. Only a
///   `404` *and* a reference that is itself a valid workspace name triggers
///   the name-based retry; every other error (including the `404` returned
///   when the reference cannot be a legal name) is preserved verbatim, so
///   RBAC existence-hiding and authorization denials stay intact.
async fn resolve_workspace_reference(
    cp: &dyn ControlPlane,
    ctx: &Context,
    reference: &str,
    fetch: Fetch,
) -> std::result::Result<String, WorkspaceResolutionError> {
    if is_uuid(reference) {
        let id_path = format!("/api/v1/workspaces/{reference}");
        match read_json(cp, ctx, &id_path, fetch).await {
            Ok(body) => {
                let id = body
                    .get("id")
                    .and_then(Value::as_str)
                    .filter(|id| !id.is_empty())
                    .unwrap_or(reference);
                return Ok(id.to_owned());
            }
            Err(
                error @ WorkspaceResolutionError::Failed(ClientError::Api { status: 404, .. }),
            ) => {
                // Workspace names may be UUID-shaped: retry as a name only
                // when the reference could legally be one. Otherwise the
                // id read's 404 is the honest answer.
                if !is_workspace_name(reference) {
                    return Err(error);
                }
            }
            Err(error) => return Err(error),
        }
    }
    let (owner, name) = split_workspace_reference(reference)?;
    let query = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("owner", &owner)
        .append_pair("name", &name)
        .append_pair("limit", "2")
        .finish();
    let body = read_json(cp, ctx, &format!("/api/v1/workspaces?{query}"), fetch).await?;
    // A list response we cannot even read rows from is a contract violation,
    // not a miss: report it honestly rather than claim "not found".
    let rows = list_rows(&body, "workspaces")
        .map_err(|error| WorkspaceResolutionError::Unavailable(error.to_string()))?;
    let self_owner = owner.eq_ignore_ascii_case(WORKSPACE_OWNER_SELF);
    let needs_current_user = self_owner && rows.iter().any(|row| {
        row.get("name")
            .and_then(Value::as_str)
            .is_some_and(|row_name| row_name.eq_ignore_ascii_case(&name))
            && workspace_self_usernames(row)
                .into_iter()
                .any(|field| matches!(field, OwnerField::Value(_)))
    });
    // No response or session context can prove that an arbitrary returned row
    // belongs to `me`. Fetch identity once when a matching row supplies a
    // username to cross-check, and reuse it for every candidate page-wide.
    let current_user = if needs_current_user {
        Some(read_current_user(cp, ctx, fetch).await?)
    } else {
        None
    };
    let mut found = Vec::new();
    for row in rows {
        let Some(row_name) = row.get("name").and_then(Value::as_str) else {
            continue;
        };
        if !row_name.eq_ignore_ascii_case(&name) {
            continue;
        }
        let owner_matches = if self_owner {
            current_user
                .as_ref()
                .is_some_and(|me| workspace_owned_by_current_user(row, me))
        } else {
            workspace_owner_name(row)
                .is_some_and(|row_owner| row_owner.eq_ignore_ascii_case(&owner))
        };
        if !owner_matches {
            continue;
        }
        found.push(row);
    }
    match found.as_slice() {
        [] => Err(WorkspaceResolutionError::NotFound(format!(
            "no workspace {reference:?} found for owner {:?}",
            if owner.eq_ignore_ascii_case(WORKSPACE_OWNER_SELF) {
                "me"
            } else {
                owner.as_str()
            }
        ))),
        [row] => row
            .get("id")
            .and_then(Value::as_str)
            .filter(|id| !id.is_empty())
            .map(str::to_owned)
            .ok_or_else(|| {
                WorkspaceResolutionError::NotFound(format!(
                    "workspace {reference:?} lookup returned no id"
                ))
            }),
        _ => Err(WorkspaceResolutionError::Ambiguous(format!(
            "multiple workspaces match {reference:?}; use a workspace id instead"
        ))),
    }
}

/// Resolve a workspace reference for normal commands. Non-404 transport and
/// API failures (including authorization denials) surface unchanged.
pub(crate) async fn resolve_workspace_id(
    cp: &dyn ControlPlane,
    ctx: &Context,
    reference: &str,
) -> Result<String> {
    resolve_workspace_reference(cp, ctx, reference, Fetch::Plain)
        .await
        .map_err(|error| anyhow::anyhow!(error))
}

/// Resolve a workspace reference under the support bundle's byte/timeout
/// budget. Errors flatten to the same honest strings `probe_json` produced.
/// A self-scoped name candidate adds at most one `/users/me` read under the
/// same per-request byte/timeout bound; the identity is reused for all candidates.
pub(crate) async fn resolve_workspace_id_bounded(
    cp: &dyn ControlPlane,
    ctx: &Context,
    reference: &str,
    max_bytes: usize,
    timeout: Duration,
) -> std::result::Result<String, String> {
    resolve_workspace_reference(
        cp,
        ctx,
        reference,
        Fetch::Bounded {
            max_bytes,
            timeout,
        },
    )
    .await
    .map_err(|error| error.to_string())
}

/// Look up one template by name inside the configured/default organization.
///
/// Explicit UUIDs are returned as a direct-id row without any list request
/// (id operations stay id operations). Names are resolved against
/// `GET /api/v1/templates?organization=<resolved id>` only — never an
/// unscoped listing, and never a fallback into another organization. The
/// match is case-insensitive (the server's uniqueness index is
/// `(organization_id, lower(name))`) and must be unique; rows the server
/// returns from a different organization are dropped client-side as defense
/// in depth against a filter-ignoring endpoint.
pub(crate) async fn find_template_row(
    cp: &dyn ControlPlane,
    ctx: &Context,
    template: &str,
) -> Result<Option<Value>> {
    if is_uuid(template) {
        return Ok(Some(json!({ "id": template })));
    }
    let organization_id = crate::resolve_organization_id(cp, ctx).await?;
    let query = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("organization", &organization_id)
        .finish();
    let body = client::remote(
        cp,
        ctx,
        "GET",
        &format!("/api/v1/templates?{query}"),
        None,
    )
    .await?;
    let mut matches = list_rows(&body, "templates")?
        .iter()
        .filter(|row| {
            row.get("name")
                .and_then(Value::as_str)
                .is_some_and(|name| name.eq_ignore_ascii_case(template))
        })
        .filter(|row| {
            row.get("organization_id")
                .and_then(Value::as_str)
                .is_none_or(|organization| organization.eq_ignore_ascii_case(&organization_id))
        });
    let first = matches.next().cloned();
    match (first, matches.next()) {
        (None, _) => Ok(None),
        (Some(row), None) => Ok(Some(row)),
        (Some(_), Some(_)) => Err(anyhow::anyhow!(
            "template {template:?} matches multiple records in organization {organization_id}; \
             use a template id instead"
        )),
    }
}

/// Scoped name lookup with an `Option` result: `templates push` needs the
/// negative answer to decide between create and reuse, and re-runs this
/// exact scoped lookup to reconcile a concurrent-create `409`.
pub(crate) async fn find_template_id(
    cp: &dyn ControlPlane,
    ctx: &Context,
    template: &str,
) -> Result<Option<String>> {
    Ok(find_template_row(cp, ctx, template)
        .await?
        .as_ref()
        .and_then(|row| row.get("id"))
        .and_then(Value::as_str)
        .map(str::to_owned))
}

/// Resolve a template reference to an id, scoped to the configured/default
/// organization. UUIDs stay direct ids; names must exist exactly once in the
/// organization; other organizations are never consulted.
pub(crate) async fn resolve_template_id(
    cp: &dyn ControlPlane,
    ctx: &Context,
    template: &str,
) -> Result<String> {
    find_template_id(cp, ctx, template)
        .await?
        .ok_or_else(|| {
            anyhow::anyhow!(
                "no template {template:?} found in organization {}",
                ctx.organization.as_deref().unwrap_or("default")
            )
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::SessionStore;

    fn context(dir: &std::path::Path, organization: Option<&str>) -> Context {
        Context {
            url: Some(url::Url::parse("https://example.test").expect("url")),
            token: Some("token".to_owned()),
            token_from_store: false,
            stored_token_url: None,
            refused_stored_token: None,
            organization: organization.map(str::to_owned),
            headers: Vec::new(),
            proxy_headers: Vec::new(),
            header_command: None,
            global_config_dir: dir.to_owned(),
            store: SessionStore::new(dir),
            verbose: 0,
            no_open: false,
            force_tty: false,
            client_tls: None,
        }
    }

    const ORG: &str = "01890a5c-45d7-7e89-8f3a-bcf4c924f301";
    const OTHER_ORG: &str = "01890a5c-45d7-7e89-8f3a-bcf4c924f309";
    const TEMPLATE_ID: &str = "01890a5c-45d7-7e89-8f3a-bcf4c924f302";
    const WORKSPACE_ID: &str = "01890a5c-45d7-7e89-8f3a-bcf4c924f303";
    const USER_ID: &str = "01890a5c-45d7-7e89-8f3a-bcf4c924f304";
    const OTHER_USER_ID: &str = "01890a5c-45d7-7e89-8f3a-bcf4c924f306";

    /// Records every request path and answers from a fixed table; paths the
    /// fake has no answer for surface `Unsupported` so tests observe the
    /// exact request set the resolver produced. Error answers are stored as
    /// status codes because [`ClientError`] is not `Clone`.
    struct RecordingControlPlane {
        requests: std::sync::Mutex<Vec<String>>,
        answers: Vec<(String, std::result::Result<Value, u16>)>,
    }

    impl RecordingControlPlane {
        fn new(answers: &[(&str, Value)]) -> Self {
            Self {
                requests: std::sync::Mutex::new(Vec::new()),
                answers: answers
                    .iter()
                    .map(|(path, body)| ((*path).to_owned(), Ok(body.clone())))
                    .collect(),
            }
        }

        fn with_errors(answers: Vec<(String, std::result::Result<Value, u16>)>) -> Self {
            Self {
                requests: std::sync::Mutex::new(Vec::new()),
                answers,
            }
        }

        fn paths(&self) -> Vec<String> {
            self.requests.lock().expect("lock").clone()
        }
    }

    #[async_trait::async_trait]
    impl ControlPlane for RecordingControlPlane {
        async fn send(
            &self,
            _ctx: &Context,
            _method: &str,
            path: &str,
            _body: Option<Value>,
        ) -> std::result::Result<Value, ClientError> {
            self.requests
                .lock()
                .expect("lock")
                .push(path.to_owned());
            self.answers
                .iter()
                .find(|(answer, _)| answer == path)
                .map(|(_, body)| match body {
                    Ok(body) => Ok(body.clone()),
                    Err(status) => Err(ClientError::Api {
                        status: *status,
                        message: format!("status {status}"),
                    }),
                })
                .unwrap_or_else(|| Err(ClientError::Unsupported(format!("unexpected {path}"))))
        }
    }

    fn scoped_list(rows: Vec<Value>) -> Value {
        json!({ "items": rows, "total": rows.len() })
    }

    fn current_user(id: &str, username: &str) -> Value {
        json!({ "id": id, "username": username, "organization": ORG })
    }

    #[test]
    fn bare_names_default_to_self_and_owner_pairs_split() {
        assert_eq!(
            split_workspace_reference("dev").expect("bare"),
            ("me".to_owned(), "dev".to_owned())
        );
        assert_eq!(
            split_workspace_reference("alice/dev").expect("owner pair"),
            ("alice".to_owned(), "dev".to_owned())
        );
        for bad in ["", "/dev", "alice/", "a/b/c", "alice//dev"] {
            assert!(
                split_workspace_reference(bad).is_err(),
                "{bad:?} must be rejected"
            );
        }
    }

    #[test]
    fn uuid_shaped_names_pass_server_name_validation() {
        // The server allows `^[a-z][a-z0-9-]{0,63}$`, so a lowercase dashed
        // UUID can be a legal workspace name; a digit-leading or
        // uppercase id cannot.
        assert!(is_workspace_name("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"));
        assert!(!is_workspace_name("01890a5c-45d7-7e89-8f3a-bcf4c924f303"));
        assert!(!is_workspace_name("AAAAAAAA-aaaa-aaaa-aaaa-aaaaaaaaaaaa"));
    }

    #[tokio::test]
    async fn template_lookup_uses_the_scoped_route_and_requires_one_match() {
        let dir = tempfile::tempdir().expect("tempdir");
        let ctx = context(dir.path(), Some(ORG));
        // The same name exists in two organizations; only the configured
        // organization's row is ever visible to the resolver because the
        // scoped route only carries that row.
        let cp = RecordingControlPlane::new(&[(
            &format!("/api/v1/templates?organization={ORG}"),
            scoped_list(vec![json!({
                "id": TEMPLATE_ID, "name": "Base", "organization_id": ORG
            })]),
        )]);
        let id = resolve_template_id(&cp, &ctx, "base")
            .await
            .expect("scoped match");
        assert_eq!(id, TEMPLATE_ID);
        // The uuid-shaped configured org short-circuits org resolution.
        assert_eq!(
            cp.paths(),
            vec![format!("/api/v1/templates?organization={ORG}")]
        );

        // A unique name that only exists in the wrong organization resolves
        // to nothing: the scoped route answers empty and no second,
        // unscoped lookup happens.
        let cp = RecordingControlPlane::new(&[(
            &format!("/api/v1/templates?organization={ORG}"),
            scoped_list(vec![]),
        )]);
        let error = resolve_template_id(&cp, &ctx, "only-in-other-org")
            .await
            .expect_err("wrong-org names never resolve");
        assert!(error.to_string().contains("only-in-other-org"), "{error}");
        assert!(error.to_string().contains(ORG), "{error}");
        assert_eq!(cp.paths().len(), 1, "never falls back to another org");
    }

    #[tokio::test]
    async fn template_lookup_drops_rows_from_other_organizations() {
        // Defense in depth: if the endpoint ignored the organization filter,
        // a foreign-org row must still never be accepted.
        let dir = tempfile::tempdir().expect("tempdir");
        let ctx = context(dir.path(), Some(ORG));
        let cp = RecordingControlPlane::new(&[(
            &format!("/api/v1/templates?organization={ORG}"),
            scoped_list(vec![json!({
                "id": "01890a5c-45d7-7e89-8f3a-bcf4c924f399",
                "name": "base",
                "organization_id": OTHER_ORG,
            })]),
        )]);
        let found = find_template_row(&cp, &ctx, "base")
            .await
            .expect("lookup");
        assert!(found.is_none(), "foreign-org rows are never accepted");
    }

    #[tokio::test]
    async fn template_lookup_requires_the_default_org_and_rejects_duplicates() {
        // Without a configured organization the resolver names `default`
        // through the organizations list, exactly like `resolve_organization_id`.
        let dir = tempfile::tempdir().expect("tempdir");
        let ctx = context(dir.path(), None);
        let cp = RecordingControlPlane::new(&[
            (
                "/api/v1/organizations",
                json!({ "items": [{ "id": ORG, "name": "default" }] }),
            ),
            (
                &format!("/api/v1/templates?organization={ORG}"),
                scoped_list(vec![json!({
                    "id": TEMPLATE_ID, "name": "BASE", "organization_id": ORG
                })]),
            ),
        ]);
        let id = resolve_template_id(&cp, &ctx, "base")
            .await
            .expect("default org scoping");
        assert_eq!(id, TEMPLATE_ID);
        assert_eq!(
            cp.paths(),
            vec![
                "/api/v1/organizations".to_owned(),
                format!("/api/v1/templates?organization={ORG}"),
            ]
        );

        // Two rows with the same live name in one organization are a server
        // contract violation: refuse rather than pick one.
        let cp = RecordingControlPlane::new(&[(
            &format!("/api/v1/templates?organization={ORG}"),
            scoped_list(vec![
                json!({ "id": TEMPLATE_ID, "name": "base", "organization_id": ORG }),
                json!({ "id": "01890a5c-45d7-7e89-8f3a-bcf4c924f398", "name": "Base", "organization_id": ORG }),
            ]),
        )]);
        let error = resolve_template_id(&cp, &ctx, "base")
            .await
            .expect_err("duplicates must not be silently selected");
        assert!(error.to_string().contains("multiple records"), "{error}");
    }

    #[tokio::test]
    async fn template_uuids_are_direct_id_operations() {
        let dir = tempfile::tempdir().expect("tempdir");
        let ctx = context(dir.path(), Some(ORG));
        let cp = RecordingControlPlane::new(&[]);
        let id = resolve_template_id(&cp, &ctx, TEMPLATE_ID)
            .await
            .expect("uuids resolve directly");
        assert_eq!(id, TEMPLATE_ID);
        assert!(cp.paths().is_empty(), "ids never hit the list route");
    }

    #[tokio::test]
    async fn bare_workspace_name_verifies_owner_me_with_one_bounded_identity_read() {
        let dir = tempfile::tempdir().expect("tempdir");
        let ctx = context(dir.path(), Some(ORG));
        let cp = RecordingControlPlane::new(&[
            (
                "/api/v1/workspaces?owner=me&name=dev&limit=2",
                scoped_list(vec![json!({
                    "id": WORKSPACE_ID,
                    "name": "DEV",
                    "organization_id": ORG,
                    "owner": {"id": USER_ID, "username": "ALICE"}
                })]),
            ),
            ("/api/v1/users/me", current_user(USER_ID, "alice")),
        ]);
        let id = resolve_workspace_id(&cp, &ctx, "dev")
            .await
            .expect("own workspace");
        assert_eq!(id, WORKSPACE_ID);
        // One bounded list plus one cached identity read: no row-by-row
        // identity requests and no pagination.
        assert_eq!(
            cp.paths(),
            vec![
                "/api/v1/workspaces?owner=me&name=dev&limit=2".to_owned(),
                "/api/v1/users/me".to_owned(),
            ]
        );
    }

    #[tokio::test]
    async fn explicit_me_owners_remain_self_scoped_and_verify_identity() {
        let dir = tempfile::tempdir().expect("tempdir");
        let ctx = context(dir.path(), Some(ORG));
        for (reference, query_owner) in [("me/dev", "me"), ("ME/dev", "ME")] {
            let list_path =
                format!("/api/v1/workspaces?owner={query_owner}&name=dev&limit=2");
            let cp = RecordingControlPlane::new(&[
                (
                    list_path.as_str(),
                    scoped_list(vec![json!({
                        "id": WORKSPACE_ID,
                        "name": "dev",
                        "organization_id": ORG,
                        "owner_name": "ALICE",
                        "owner_id": USER_ID,
                        "owner": {"id": USER_ID, "username": "alice"}
                    })]),
                ),
                ("/api/v1/users/me", current_user(USER_ID, "alice")),
            ]);
            let id = resolve_workspace_id(&cp, &ctx, reference)
                .await
                .expect("an explicit me owner still verifies the caller's own row");
            assert_eq!(id, WORKSPACE_ID);
            assert_eq!(
                cp.paths(),
                vec![list_path.clone(), "/api/v1/users/me".to_owned()],
                "one bounded list and at most one identity read for {reference}"
            );

            let cp = RecordingControlPlane::new(&[
                (
                    list_path.as_str(),
                    scoped_list(vec![json!({
                        "id": WORKSPACE_ID,
                        "name": "dev",
                        "organization_id": ORG,
                        "owner_name": "mallory",
                        "owner_id": OTHER_USER_ID,
                        "owner": {"id": OTHER_USER_ID, "username": "mallory"}
                    })]),
                ),
                ("/api/v1/users/me", current_user(USER_ID, "alice")),
            ]);
            let error = resolve_workspace_id(&cp, &ctx, reference)
                .await
                .expect_err("explicit me must not trust a foreign row");
            assert!(error.to_string().contains("no workspace"), "{error}");
            assert_eq!(
                cp.paths(),
                vec![list_path, "/api/v1/users/me".to_owned()],
                "foreign explicit-me rows still require one cached identity read"
            );
        }
    }

    #[tokio::test]
    async fn owner_me_rejects_foreign_rows_even_in_the_configured_organization() {
        let dir = tempfile::tempdir().expect("tempdir");
        let ctx = context(dir.path(), Some(ORG));
        let cp = RecordingControlPlane::new(&[
            (
                "/api/v1/workspaces?owner=me&name=dev&limit=2",
                scoped_list(vec![json!({
                    "id": WORKSPACE_ID,
                    "name": "dev",
                    "organization_id": ORG,
                    "owner": {"id": OTHER_USER_ID, "username": "mallory"}
                })]),
            ),
            ("/api/v1/users/me", current_user(USER_ID, "alice")),
        ]);
        let error = resolve_workspace_id(&cp, &ctx, "dev")
            .await
            .expect_err("organization membership is not ownership evidence");
        assert!(error.to_string().contains("no workspace"), "{error}");
        assert_eq!(cp.paths().len(), 2);

        // The same bounded page can contain a foreign row beside the caller's
        // row. Only the verified current-user row participates in ambiguity.
        let cp = RecordingControlPlane::new(&[
            (
                "/api/v1/workspaces?owner=me&name=dev&limit=2",
                scoped_list(vec![
                    json!({
                        "id": "01890a5c-45d7-7e89-8f3a-bcf4c924f310",
                        "name": "dev",
                        "organization_id": ORG,
                        "owner": {"id": OTHER_USER_ID, "username": "mallory"}
                    }),
                    json!({
                        "id": WORKSPACE_ID,
                        "name": "dev",
                        "organization_id": ORG,
                        "owner": {"id": USER_ID, "username": "alice"}
                    }),
                ]),
            ),
            ("/api/v1/users/me", current_user(USER_ID, "alice")),
        ]);
        let id = resolve_workspace_id(&cp, &ctx, "dev")
            .await
            .expect("the unique own row survives foreign-row filtering");
        assert_eq!(id, WORKSPACE_ID);
        assert_eq!(cp.paths().len(), 2);
    }

    #[tokio::test]
    async fn self_verification_rejects_conflicting_or_malformed_dual_owner_fields() {
        let dir = tempfile::tempdir().expect("tempdir");
        let ctx = context(dir.path(), Some(ORG));
        let list_path = "/api/v1/workspaces?owner=me&name=dev&limit=2";
        let conflicting_rows = [
            // The flat username and id both match alice, but neither may mask
            // the nested username's conflict.
            json!({
                "id": WORKSPACE_ID,
                "name": "dev",
                "owner_name": "alice",
                "owner_id": USER_ID,
                "owner": {"id": USER_ID, "username": "mallory"}
            }),
            // Likewise, a matching flat id must not hide a foreign nested id.
            json!({
                "id": WORKSPACE_ID,
                "name": "dev",
                "owner_name": "alice",
                "owner_id": USER_ID,
                "owner": {"id": OTHER_USER_ID, "username": "alice"}
            }),
            // A malformed supplied field is not "missing" and cannot be
            // ignored in favor of a valid duplicate.
            json!({
                "id": WORKSPACE_ID,
                "name": "dev",
                "owner_name": "alice",
                "owner_id": 42,
                "owner": {"id": USER_ID, "username": "alice"}
            }),
        ];
        for row in conflicting_rows {
            let cp = RecordingControlPlane::new(&[
                (list_path, scoped_list(vec![row])),
                ("/api/v1/users/me", current_user(USER_ID, "alice")),
            ]);
            let error = resolve_workspace_id(&cp, &ctx, "dev")
                .await
                .expect_err("every flat and nested identity field must agree");
            assert!(error.to_string().contains("no workspace"), "{error}");
            assert_eq!(
                cp.paths(),
                vec![list_path.to_owned(), "/api/v1/users/me".to_owned()]
            );
        }

        // An inconsistent row beside a valid own row is filtered out rather
        // than masking the valid row or creating a false ambiguity.
        let cp = RecordingControlPlane::new(&[
            (
                list_path,
                scoped_list(vec![
                    json!({
                        "id": "01890a5c-45d7-7e89-8f3a-bcf4c924f310",
                        "name": "dev",
                        "owner_name": "alice",
                        "owner_id": USER_ID,
                        "owner": {"id": USER_ID, "username": "mallory"}
                    }),
                    json!({
                        "id": WORKSPACE_ID,
                        "name": "dev",
                        "owner_name": "alice",
                        "owner_id": USER_ID,
                        "owner": {"id": USER_ID, "username": "alice"}
                    }),
                ]),
            ),
            ("/api/v1/users/me", current_user(USER_ID, "alice")),
        ]);
        let id = resolve_workspace_id(&cp, &ctx, "dev")
            .await
            .expect("the consistent own row survives a conflicting foreign row");
        assert_eq!(id, WORKSPACE_ID);
        assert_eq!(
            cp.paths(),
            vec![list_path.to_owned(), "/api/v1/users/me".to_owned()]
        );
    }

    #[tokio::test]
    async fn self_verification_preserves_flat_only_and_nested_only_projections() {
        let dir = tempfile::tempdir().expect("tempdir");
        let ctx = context(dir.path(), None);
        let list_path = "/api/v1/workspaces?owner=me&name=dev&limit=2";
        for row in [
            json!({
                "id": WORKSPACE_ID,
                "name": "dev",
                "owner_name": "alice",
                "owner_id": USER_ID
            }),
            json!({
                "id": WORKSPACE_ID,
                "name": "dev",
                "owner": {"id": USER_ID, "username": "alice"}
            }),
        ] {
            let cp = RecordingControlPlane::new(&[
                (list_path, scoped_list(vec![row])),
                ("/api/v1/users/me", current_user(USER_ID, "alice")),
            ]);
            let id = resolve_workspace_id(&cp, &ctx, "dev")
                .await
                .expect("a consistent legacy projection remains resolvable");
            assert_eq!(id, WORKSPACE_ID);
            assert_eq!(
                cp.paths(),
                vec![list_path.to_owned(), "/api/v1/users/me".to_owned()]
            );
        }
    }

    #[tokio::test]
    async fn owner_me_skips_identity_when_no_name_candidate_exists() {
        let dir = tempfile::tempdir().expect("tempdir");
        let ctx = context(dir.path(), None);
        let list_path = "/api/v1/workspaces?owner=me&name=dev&limit=2";
        let cp = RecordingControlPlane::new(&[(
            list_path,
            scoped_list(vec![json!({
                "id": WORKSPACE_ID, "name": "other", "owner_name": "alice"
            })]),
        )]);
        let error = resolve_workspace_id(&cp, &ctx, "dev")
            .await
            .expect_err("a mismatched name is not a candidate");
        assert!(error.to_string().contains("no workspace"), "{error}");
        assert_eq!(cp.paths(), vec![list_path.to_owned()]);

        for page in [
            scoped_list(vec![]),
            scoped_list(vec![json!({
                "id": WORKSPACE_ID,
                "name": "dev",
                "owner_id": USER_ID,
                "owner": {"id": USER_ID, "name": "alice"}
            })]),
        ] {
            let cp = RecordingControlPlane::new(&[(list_path, page)]);
            let error = resolve_workspace_id(&cp, &ctx, "dev")
                .await
                .expect_err("empty and username-less pages are not verifiable");
            assert!(error.to_string().contains("no workspace"), "{error}");
            assert_eq!(
                cp.paths(),
                vec![list_path.to_owned()],
                "empty and username-less pages need no identity read"
            );
        }
    }

    #[tokio::test]
    async fn identical_names_in_two_owners_stay_owner_scoped() {
        // `alice/dev` verifies the returned row's owner identity; a server
        // (or fake) that answers with bob's workspace is rejected.
        let dir = tempfile::tempdir().expect("tempdir");
        let ctx = context(dir.path(), None);
        let cp = RecordingControlPlane::new(&[(
            "/api/v1/workspaces?owner=alice&name=dev&limit=2",
            scoped_list(vec![json!({
                "id": "01890a5c-45d7-7e89-8f3a-bcf4c924f310",
                "name": "dev",
                "owner": { "username": "bob" },
            })]),
        )]);
        let error = resolve_workspace_id(&cp, &ctx, "alice/dev")
            .await
            .expect_err("identity is verified client-side");
        assert!(error.to_string().contains("no workspace"), "{error}");
        assert_eq!(
            cp.paths().len(),
            1,
            "explicit non-me owners need no /users/me"
        );

        let cp = RecordingControlPlane::new(&[(
            "/api/v1/workspaces?owner=alice&name=dev&limit=2",
            scoped_list(vec![json!({
                "id": WORKSPACE_ID,
                "name": "DEV",
                "owner_name": "Alice",
            })]),
        )]);
        let id = resolve_workspace_id(&cp, &ctx, "alice/dev")
            .await
            .expect("case-insensitive identity match");
        assert_eq!(id, WORKSPACE_ID);
        assert_eq!(
            cp.paths().len(),
            1,
            "explicit non-me owners need no /users/me"
        );
    }

    #[tokio::test]
    async fn multiple_visible_matches_are_ambiguous_not_scanned() {
        let dir = tempfile::tempdir().expect("tempdir");
        let ctx = context(dir.path(), None);
        let cp = RecordingControlPlane::new(&[
            (
                "/api/v1/workspaces?owner=me&name=dev&limit=2",
                json!({
                    "items": [
                        {
                            "id": "01890a5c-45d7-7e89-8f3a-bcf4c924f310",
                            "name": "dev",
                            "owner": {"id": USER_ID, "username": "alice"}
                        },
                        {
                            "id": "01890a5c-45d7-7e89-8f3a-bcf4c924f311",
                            "name": "dev",
                            "owner": {"id": USER_ID, "username": "alice"}
                        },
                    ],
                    "next_cursor": "never-followed",
                }),
            ),
            ("/api/v1/users/me", current_user(USER_ID, "alice")),
        ]);
        let error = resolve_workspace_id(&cp, &ctx, "dev")
            .await
            .expect_err("two rows must be an ambiguity error");
        assert!(error.to_string().contains("multiple workspaces"), "{error}");
        assert_eq!(cp.paths().len(), 2, "one list and one identity read; no cursor");
    }

    #[tokio::test]
    async fn uuid_references_attempt_the_id_read_first() {
        let dir = tempfile::tempdir().expect("tempdir");
        let ctx = context(dir.path(), None);
        let cp = RecordingControlPlane::new(&[(
            &format!("/api/v1/workspaces/{WORKSPACE_ID}"),
            json!({ "id": WORKSPACE_ID, "name": "dev" }),
        )]);
        let id = resolve_workspace_id(&cp, &ctx, WORKSPACE_ID)
            .await
            .expect("id read succeeds");
        assert_eq!(id, WORKSPACE_ID);
        assert_eq!(cp.paths(), vec![format!("/api/v1/workspaces/{WORKSPACE_ID}")]);
    }

    #[tokio::test]
    async fn uuid_id_404_falls_back_to_a_name_only_for_legal_names() {
        // A lowercase dashed UUID is a legal workspace name: after the id
        // read answers 404, the name retry (owner=me) must run.
        let name_id = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa";
        let dir = tempfile::tempdir().expect("tempdir");
        let ctx = context(dir.path(), None);
        let cp = RecordingControlPlane::with_errors(vec![
            (
                format!("/api/v1/workspaces/{name_id}"),
                Err(404),
            ),
            (
                format!("/api/v1/workspaces?owner=me&name={name_id}&limit=2"),
                Ok(scoped_list(vec![json!({
                    "id": WORKSPACE_ID,
                    "name": name_id,
                    "owner": {"id": USER_ID, "username": "alice"}
                })])),
            ),
            (
                "/api/v1/users/me".to_owned(),
                Ok(current_user(USER_ID, "alice")),
            ),
        ]);
        let id = resolve_workspace_id(&cp, &ctx, name_id)
            .await
            .expect("UUID-shaped name falls back after 404");
        assert_eq!(id, WORKSPACE_ID);
        assert_eq!(
            cp.paths(),
            vec![
                format!("/api/v1/workspaces/{name_id}"),
                format!("/api/v1/workspaces?owner=me&name={name_id}&limit=2"),
                "/api/v1/users/me".to_owned(),
            ]
        );

        // A digit-leading id cannot be a workspace name: the 404 itself is
        // the honest, preserved answer with no wasted name round-trip.
        let cp = RecordingControlPlane::with_errors(vec![(
            format!("/api/v1/workspaces/{WORKSPACE_ID}"),
            Err(404),
        )]);
        let error = resolve_workspace_id(&cp, &ctx, WORKSPACE_ID)
            .await
            .expect_err("404 is preserved for non-name-shaped ids");
        assert!(
            error.downcast_ref::<WorkspaceResolutionError>().is_some(),
            "the resolver error stays the outer type: {error}"
        );
        let survived = error
            .chain()
            .filter_map(|cause| cause.downcast_ref::<ClientError>())
            .any(|cause| matches!(cause, ClientError::Api { status: 404, .. }));
        assert!(
            survived,
            "the original 404 must survive the transparent source chain: {error}"
        );
        assert_eq!(cp.paths(), vec![format!("/api/v1/workspaces/{WORKSPACE_ID}")]);
    }

    #[tokio::test]
    async fn non_404_failures_are_preserved_without_a_name_retry() {
        for status in [401_u16, 403, 500] {
            let dir = tempfile::tempdir().expect("tempdir");
            let ctx = context(dir.path(), None);
            let cp = RecordingControlPlane::with_errors(vec![(
                format!("/api/v1/workspaces/{WORKSPACE_ID}"),
                Err(status),
            )]);
            let error = resolve_workspace_id(&cp, &ctx, WORKSPACE_ID)
                .await
                .expect_err("non-404 errors must surface verbatim");
            assert!(
                error
                    .downcast_ref::<WorkspaceResolutionError>()
                    .is_some(),
                "the resolver error stays the outer type: {error}"
            );
            let inner = error
                .chain()
                .find_map(|cause| cause.downcast_ref::<ClientError>())
                .expect("the client error stays on the transparent source chain");
            assert!(
                matches!(inner, ClientError::Api { status: code, .. } if *code == status),
                "{error}"
            );
            assert_eq!(cp.paths().len(), 1, "no retry after a non-404");
        }
    }

    #[tokio::test]
    async fn malformed_self_identity_and_owner_metadata_are_not_accepted() {
        let dir = tempfile::tempdir().expect("tempdir");
        let ctx = context(dir.path(), None);
        let cp = RecordingControlPlane::new(&[(
            "/api/v1/workspaces?owner=me&name=dev&limit=2",
            json!({"unexpected": true}),
        )]);
        let error = resolve_workspace_id(&cp, &ctx, "dev")
            .await
            .expect_err("a malformed list is not a miss");
        assert!(
            error.to_string().contains("malformed workspaces"),
            "{error}"
        );
        assert_eq!(cp.paths().len(), 1, "no identity read after a bad list");

        let cp = RecordingControlPlane::new(&[
            (
                "/api/v1/workspaces?owner=me&name=dev&limit=2",
                scoped_list(vec![json!({
                    "id": WORKSPACE_ID, "name": "dev", "owner_name": "alice"
                })]),
            ),
            ("/api/v1/users/me", json!({"id": USER_ID})),
        ]);
        let error = resolve_workspace_id(&cp, &ctx, "dev")
            .await
            .expect_err("a malformed identity response is not a miss");
        assert!(
            error.to_string().contains("malformed /users/me"),
            "{error}"
        );

        let cp = RecordingControlPlane::new(&[
            (
                "/api/v1/workspaces?owner=me&name=dev&limit=2",
                scoped_list(vec![json!({
                    "id": WORKSPACE_ID,
                    "name": "dev",
                    "owner_name": "alice",
                    "owner_id": USER_ID,
                    "owner": {"id": USER_ID, "username": "alice"}
                })]),
            ),
            ("/api/v1/users/me", json!({"username": "alice"})),
        ]);
        let error = resolve_workspace_id(&cp, &ctx, "dev")
            .await
            .expect_err("a row id cannot be checked against a missing current id");
        assert!(error.to_string().contains("no workspace"), "{error}");
        assert_eq!(cp.paths().len(), 2);

        // A display name is not a username or immutable user id. Even when it
        // happens to equal the current username, the row remains unverified.
        let cp = RecordingControlPlane::new(&[(
            "/api/v1/workspaces?owner=me&name=dev&limit=2",
            scoped_list(vec![json!({
                "id": WORKSPACE_ID,
                "name": "dev",
                "owner": {"name": "alice"}
            })]),
        )]);
        let error = resolve_workspace_id(&cp, &ctx, "dev")
            .await
            .expect_err("display-name-only owner metadata is insufficient");
        assert!(error.to_string().contains("no workspace"), "{error}");
        assert_eq!(cp.paths().len(), 1, "unverifiable rows need no identity read");

        let cp = RecordingControlPlane::new(&[
            (
                "/api/v1/workspaces?owner=me&name=dev&limit=2",
                scoped_list(vec![json!({
                    "id": WORKSPACE_ID,
                    "name": "dev",
                    "owner": {"id": OTHER_USER_ID, "username": "alice"}
                })]),
            ),
            ("/api/v1/users/me", current_user(USER_ID, "alice")),
        ]);
        let error = resolve_workspace_id(&cp, &ctx, "dev")
            .await
            .expect_err("a matching username cannot override a foreign id");
        assert!(error.to_string().contains("no workspace"), "{error}");
    }

    #[tokio::test]
    async fn bounded_resolution_reports_plain_error_strings() {
        let dir = tempfile::tempdir().expect("tempdir");
        let ctx = context(dir.path(), None);
        let cp = RecordingControlPlane::new(&[
            (
                "/api/v1/workspaces?owner=me&name=dev&limit=2",
                scoped_list(vec![json!({
                    "id": WORKSPACE_ID,
                    "name": "dev",
                    "owner_name": "alice"
                })]),
            ),
            ("/api/v1/users/me", current_user(USER_ID, "alice")),
        ]);
        let id = resolve_workspace_id_bounded(
            &cp,
            &ctx,
            "dev",
            1024 * 1024,
            Duration::from_secs(1),
        )
        .await
        .expect("bounded list and identity reads succeed");
        assert_eq!(id, WORKSPACE_ID);
        assert_eq!(
            cp.paths(),
            vec![
                "/api/v1/workspaces?owner=me&name=dev&limit=2".to_owned(),
                "/api/v1/users/me".to_owned(),
            ]
        );
    }
}
