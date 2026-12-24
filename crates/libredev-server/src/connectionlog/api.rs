//! `GET /connectionlog`: filtered, RBAC-scoped connection-log reads.
//!
//! Behavioral shape follows the enterprise reference (newest-first,
//! `key:value` search vocabulary, ongoing/completed status, capped total)
//! implemented independently over this repo's table and conventions:
//!
//! - Pagination is the repo-standard opaque keyset cursor
//!   ([`store::ConnectionCursor`]), not offset paging: deep pages stay
//!   index-cheap and rows shifting under a live writer never duplicate or
//!   skip across pages.
//! - Scope: the deployment owner (site wildcard) and holders of a site-level
//!   `audit_log/read` see every row. Per organization, `audit_log/read`
//!   widens to all rows of that organization; plain members see rows whose
//!   `user_id` is themselves (the same owner/auditor posture as the firewall
//!   decision trail). Narrowing with `organization:` to an organization you
//!   neither belong to nor can audit refuses with the canonical 403 — no
//!   empty-list oracle for foreign organizations.
//! - Redaction is a projection concern (see [`store`]); the writers are
//!   other lanes' files and do not sanitize free text.

use axum::Json;
use axum::Router;
use axum::extract::{Query, State};
use axum::routing::get;
use chrono::{DateTime, Utc};
use serde::Deserialize;
use sqlx::PgPool;
use uuid::Uuid;

use crate::ApiError;
use crate::ApiResult;
use crate::AppState;
use crate::authn::AuthContext;
use crate::authorization::{Action, Authorizer, Resource, resources};

use super::store::{self, ConnectionCursor, ConnectionFilters, ConnectionLogPage, MAX_PAGE_SIZE};

/// The table's CHECK vocabulary, in reference order.
pub const METHODS: [&str; 5] = [
    "ssh",
    "reconnecting_pty",
    "workspace_app",
    "port_forwarding",
    "tunnel",
];

/// The route (path relative to `/api/v1`), merged by
/// `router.rs::api_router_with_auth`.
pub fn routes() -> Router<AppState> {
    Router::new().route("/connectionlog", get(list_route))
}

/// Raw query parameters. The `q` search string and direct filter fields are
/// both accepted; direct fields take precedence. Everything is a string so
/// a malformed value produces a validation error, never a confusing 400
/// from a typed extractor.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct ConnectionQueryParams {
    #[serde(default)]
    pub q: Option<String>,
    #[serde(default)]
    pub limit: Option<String>,
    #[serde(default)]
    pub after: Option<String>,
    #[serde(default)]
    pub organization: Option<String>,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub workspace_owner: Option<String>,
    #[serde(default)]
    pub workspace_id: Option<String>,
    #[serde(default)]
    pub agent_id: Option<String>,
    #[serde(default)]
    pub connection_id: Option<String>,
    #[serde(default)]
    pub client_session_id: Option<String>,
    #[serde(default)]
    pub method: Option<String>,
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub connected_after: Option<String>,
    #[serde(default)]
    pub connected_before: Option<String>,
}

async fn list_route(
    State(state): State<AppState>,
    auth: AuthContext,
    authz: Authorizer,
    Query(params): Query<ConnectionQueryParams>,
) -> ApiResult<Json<ConnectionLogPage>> {
    auth.require_scope("read")?;
    let db = pool(&state)?;
    let scope = resolve_scope(&authz, db).await?;

    let (mut filters, organization) = normalize(&params, auth.user.id)?;
    filters.actor = auth.user.id;
    filters.site_wide = scope.site_wide;
    filters.audit_orgs = scope.audit_orgs.clone();

    // Organization narrowing must not probe foreign organizations: resolve
    // the id-or-name, then refuse with the canonical 403 when the caller
    // neither belongs to the organization nor audits it (no empty-list
    // oracle). Unknown organizations 404 like any absent resource.
    if let Some(raw) = organization {
        let organization = match Uuid::parse_str(&raw) {
            Ok(id) => Some(id),
            Err(_) => store::organization_by_name(db, &raw)
                .await
                .map_err(internal)?,
        };
        let organization =
            organization.ok_or_else(|| ApiError::from(libredev_common::Error::not_found()))?;
        if !scope.allows_organization(organization, &authz.actor().memberships) {
            return Err(forbidden());
        }
        filters.organization_id = Some(organization);
    }

    Ok(Json(
        store::read_page(db, &filters).await.map_err(internal)?,
    ))
}

/// RBAC verdict for one request.
struct Scope {
    site_wide: bool,
    audit_orgs: Vec<Uuid>,
}

impl Scope {
    fn allows_organization(&self, organization: Uuid, memberships: &[Uuid]) -> bool {
        self.site_wide
            || self.audit_orgs.contains(&organization)
            || memberships.contains(&organization)
    }
}

/// Resolve the caller's visibility: a bare `audit_log` resource fires only
/// site-level grants (org grants need `in_org`/`any_org`, see the engine),
/// so the bare decision is exactly "site-wide auditor". Otherwise enumerate
/// organizations and keep the ones where the org-scoped decision allows —
/// org grants fire only for organizations the actor is a member of, so the
/// auditor set is always a subset of the memberships.
async fn resolve_scope(authz: &Authorizer, db: &PgPool) -> ApiResult<Scope> {
    let bare = Resource::new(resources::AUDIT_LOG);
    if authz.decision(Action::Read, &bare).is_allow() {
        return Ok(Scope {
            site_wide: true,
            audit_orgs: Vec::new(),
        });
    }
    let mut audit_orgs = Vec::new();
    for organization in store::organization_ids(db).await.map_err(internal)? {
        let resource = Resource::new(resources::AUDIT_LOG).in_org(organization);
        if authz.decision(Action::Read, &resource).is_allow() {
            audit_orgs.push(organization);
        }
    }
    Ok(Scope {
        site_wide: false,
        audit_orgs,
    })
}

/// Validate and normalize raw query parameters into store filters (the
/// scope fields are filled by the caller). `me` on `username` or
/// `workspace_owner` resolves to the actor id without conflating it with a
/// literal username. The organization narrowing is returned as the raw
/// id-or-name string because only the handler can resolve names against the
/// database and enforce the membership/auditor refusal.
///
/// # Errors
///
/// Returns a validation error naming the offending field.
#[allow(clippy::type_complexity)]
pub fn normalize(
    params: &ConnectionQueryParams,
    actor_id: Uuid,
) -> ApiResult<(ConnectionFilters, Option<String>)> {
    let mut filters = ConnectionFilters::default();
    let mut organization: Option<String> = None;
    if let Some(query) = &params.q {
        for (key, value) in parse_search_query(query)? {
            apply_filter(&mut filters, &mut organization, &key, &value, actor_id)?;
        }
    }
    for (field, value) in [
        ("organization", params.organization.as_deref()),
        ("username", params.username.as_deref()),
        ("workspace_owner", params.workspace_owner.as_deref()),
        ("workspace_id", params.workspace_id.as_deref()),
        ("agent_id", params.agent_id.as_deref()),
        ("connection_id", params.connection_id.as_deref()),
        ("client_session_id", params.client_session_id.as_deref()),
        ("method", params.method.as_deref()),
        ("status", params.status.as_deref()),
        ("connected_after", params.connected_after.as_deref()),
        ("connected_before", params.connected_before.as_deref()),
    ] {
        if let Some(value) = value {
            apply_filter(&mut filters, &mut organization, field, value, actor_id)?;
        }
    }

    if let Some(raw) = params.limit.as_deref().map(str::trim)
        && !raw.is_empty()
    {
        let parsed = raw
            .parse::<usize>()
            .map_err(|_| validation("limit", "expected an integer"))?;
        if !(1..=MAX_PAGE_SIZE).contains(&parsed) {
            return Err(validation(
                "limit",
                format!("must be between 1 and {MAX_PAGE_SIZE}"),
            ));
        }
        filters.limit = parsed;
    }
    if let Some(raw) = params.after.as_deref().map(str::trim)
        && !raw.is_empty()
    {
        filters.cursor = Some(
            ConnectionCursor::decode(raw)
                .ok_or_else(|| validation("after", "expected a cursor"))?,
        );
    }
    if let (Some(after), Some(before)) = (filters.connected_after, filters.connected_before)
        && after > before
    {
        return Err(validation(
            "connected_after",
            "must not be after `connected_before`",
        ));
    }
    Ok((filters, organization))
}

fn apply_filter(
    filters: &mut ConnectionFilters,
    organization: &mut Option<String>,
    key: &str,
    raw: &str,
    actor_id: Uuid,
) -> ApiResult<()> {
    let value = raw.trim();
    match key {
        // The handler resolves id-or-name against the database and refuses
        // foreign organizations; normalize only keeps the raw term.
        "organization" => {
            *organization = Some(nonempty(key, value)?.to_owned());
        }
        "username" | "user" => {
            if value.is_empty() {
                return Err(validation(key, "must not be empty"));
            }
            if value == "me" {
                filters.user_id = Some(actor_id);
                filters.username = None;
            } else {
                filters.username = Some(value.to_owned());
                filters.user_id = None;
            }
        }
        "workspace_owner" => {
            if value.is_empty() {
                return Err(validation(key, "must not be empty"));
            }
            if value == "me" {
                filters.workspace_owner_id = Some(actor_id);
                filters.workspace_owner = None;
            } else {
                filters.workspace_owner = Some(value.to_owned());
                filters.workspace_owner_id = None;
            }
        }
        "workspace_id" => {
            filters.workspace_id = parse_optional_uuid(key, value)?;
        }
        "agent_id" => {
            filters.agent_id = parse_optional_uuid(key, value)?;
        }
        "connection_id" => {
            filters.connection_id = parse_optional_uuid(key, value)?;
        }
        "client_session_id" => {
            filters.client_session_id = Some(nonempty(key, value)?.to_owned());
        }
        "method" => {
            filters.method = Some(match value {
                "" => return Err(validation(key, "must not be empty")),
                other => METHODS
                    .into_iter()
                    .find(|method| *method == other)
                    .ok_or_else(|| {
                        validation(key, format!("expected one of {}", METHODS.join(", ")))
                    })?,
            });
        }
        "status" => {
            filters.ongoing = Some(match value {
                "ongoing" => true,
                "completed" => false,
                _ => {
                    return Err(validation(key, "expected `ongoing` or `completed`"));
                }
            });
        }
        "connected_after" => {
            filters.connected_after = Some(parse_time(key, value)?);
        }
        "connected_before" => {
            filters.connected_before = Some(parse_time(key, value)?);
        }
        _ => {
            return Err(validation("q", format!("unknown filter `{key}`")));
        }
    }
    Ok(())
}

/// Parse whitespace-separated `key:value` and `key=value` terms. Quoted
/// values may contain whitespace and backslash escapes. Unkeyed text is a
/// contract break (the reference refuses it): every term must carry a key.
fn parse_search_query(query: &str) -> Result<Vec<(String, String)>, ApiError> {
    let characters = query.chars().collect::<Vec<_>>();
    let mut terms = Vec::new();
    let mut index = 0;
    while index < characters.len() {
        while index < characters.len() && characters[index].is_whitespace() {
            index += 1;
        }
        if index >= characters.len() {
            break;
        }
        let mut key = String::new();
        while index < characters.len()
            && !characters[index].is_whitespace()
            && !matches!(characters[index], ':' | '=')
        {
            key.push(characters[index]);
            index += 1;
        }
        if key.is_empty() || index >= characters.len() || !matches!(characters[index], ':' | '=') {
            return Err(validation(
                "q",
                "expected `key:value` terms; bare text is not searchable",
            ));
        }
        index += 1;
        let mut value = String::new();
        if index < characters.len() && matches!(characters[index], '\'' | '"') {
            let quote = characters[index];
            index += 1;
            let mut closed = false;
            while index < characters.len() {
                match characters[index] {
                    '\\' if index + 1 < characters.len() => {
                        index += 1;
                        value.push(characters[index]);
                        index += 1;
                    }
                    character if character == quote => {
                        index += 1;
                        closed = true;
                        break;
                    }
                    character => {
                        value.push(character);
                        index += 1;
                    }
                }
            }
            if !closed {
                return Err(validation("q", "unterminated quoted value"));
            }
            if index < characters.len() && !characters[index].is_whitespace() {
                return Err(validation("q", "expected whitespace after a quoted value"));
            }
        } else {
            while index < characters.len() && !characters[index].is_whitespace() {
                if characters[index] == '\\' && index + 1 < characters.len() {
                    index += 1;
                }
                value.push(characters[index]);
                index += 1;
            }
        }
        terms.push((key, value));
    }
    Ok(terms)
}

fn validation(field: impl Into<String>, detail: impl Into<String>) -> ApiError {
    ApiError::from(
        libredev_common::Error::validation("Invalid connection search query.")
            .with_validation(field, detail),
    )
}

fn internal(error: sqlx::Error) -> ApiError {
    ApiError::from(
        libredev_common::Error::internal("Connection log search failed.")
            .with_detail(error.to_string()),
    )
}

fn forbidden() -> ApiError {
    ApiError::from(libredev_common::Error::forbidden(
        "You do not have permission to perform this action.",
    ))
}

fn parse_time(field: &str, raw: &str) -> ApiResult<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(raw)
        .map(|time| time.with_timezone(&Utc))
        .map_err(|_| validation(field, "expected an RFC 3339 timestamp"))
}

fn parse_uuid(field: &str, raw: &str) -> ApiResult<Uuid> {
    Uuid::parse_str(raw).map_err(|_| validation(field, "expected a UUID"))
}

fn parse_optional_uuid(field: &str, raw: &str) -> ApiResult<Option<Uuid>> {
    if raw.is_empty() {
        return Ok(None);
    }
    Ok(Some(parse_uuid(field, raw)?))
}

fn nonempty<'a>(field: &str, raw: &'a str) -> ApiResult<&'a str> {
    (!raw.is_empty())
        .then_some(raw)
        .ok_or_else(|| validation(field, "must not be empty"))
}

fn pool(state: &AppState) -> Result<&PgPool, ApiError> {
    state.db.as_ref().ok_or_else(|| {
        ApiError::from(libredev_common::Error::unavailable(
            "The connection log needs the control-plane database.",
        ))
    })
}
#[cfg(test)]
mod tests {
    use super::*;

    fn query(q: &str) -> ConnectionQueryParams {
        ConnectionQueryParams {
            q: Some(q.to_owned()),
            ..Default::default()
        }
    }

    #[test]
    fn q_terms_normalize_into_filters() {
        let actor = Uuid::now_v7();
        let workspace = Uuid::now_v7();
        let (filters, organization) = normalize(
            &query(&format!(
                "method:ssh status:ongoing workspace_id:{workspace} \
                 connected_after:2026-01-01T00:00:00Z username:ada"
            )),
            actor,
        )
        .expect("valid query");
        assert_eq!(filters.method, Some("ssh"));
        assert_eq!(filters.ongoing, Some(true));
        assert_eq!(filters.workspace_id, Some(workspace));
        assert_eq!(filters.username.as_deref(), Some("ada"));
        assert!(filters.user_id.is_none());
        assert_eq!(
            filters.connected_after,
            Some(
                DateTime::parse_from_rfc3339("2026-01-01T00:00:00Z")
                    .expect("t")
                    .with_timezone(&Utc)
            )
        );
        assert_eq!(filters.limit, store::DEFAULT_PAGE_SIZE);
        assert!(organization.is_none());
    }

    #[test]
    fn organization_stays_raw_for_the_handler_to_resolve() {
        // Both `q` and the direct parameter hand the id-or-name to the
        // handler, which owns name lookup and the membership refusal; the
        // direct parameter wins over `q` like every other field.
        let actor = Uuid::new_v4();
        let (filters, organization) = normalize(&query("organization:alpha"), actor).expect("ok");
        assert_eq!(organization.as_deref(), Some("alpha"));
        assert!(filters.organization_id.is_none());

        let mut params = query("organization:alpha");
        let direct = Uuid::now_v7().to_string();
        params.organization = Some(direct.clone());
        let (_, organization) = normalize(&params, actor).expect("ok");
        assert_eq!(organization.as_deref(), Some(direct.as_str()));
    }

    #[test]
    fn me_filters_resolve_to_the_actor_not_a_literal_username() {
        let actor = Uuid::now_v7();
        let (filters, _) =
            normalize(&query("username:me workspace_owner:me"), actor).expect("valid");
        assert_eq!(filters.user_id, Some(actor));
        assert_eq!(filters.workspace_owner_id, Some(actor));
        assert!(filters.username.is_none());
        assert!(filters.workspace_owner.is_none());
        // `me` is the keyword on the direct parameters too (the reference
        // posture); a user literally named "me" is filtered by id instead.
        let (filters, _) = normalize(
            &ConnectionQueryParams {
                username: Some("me".to_owned()),
                ..Default::default()
            },
            actor,
        )
        .expect("valid");
        assert_eq!(filters.user_id, Some(actor));
    }

    #[test]
    fn direct_parameters_take_precedence_over_q() {
        let actor = Uuid::now_v7();
        let mut params = query("method:ssh");
        params.method = Some("tunnel".to_owned());
        let (filters, _) = normalize(&params, actor).expect("valid");
        assert_eq!(filters.method, Some("tunnel"));
    }

    #[test]
    fn quoted_values_and_escapes_survive_parsing() {
        let terms = parse_search_query("client_session_id:\"a b\\tc\" method:tunnel").expect("ok");
        assert_eq!(terms.len(), 2);
        assert_eq!(terms[0].0, "client_session_id");
        assert!(terms[0].1.starts_with("a b"));
        assert_eq!(terms[1], ("method".to_owned(), "tunnel".to_owned()));
        // `key=value` is accepted alongside `key:value`.
        let terms = parse_search_query("status=completed").expect("ok");
        assert_eq!(terms[0], ("status".to_owned(), "completed".to_owned()));
    }

    #[test]
    fn garbage_filters_refuse_with_named_validations() {
        let actor = Uuid::new_v4();
        assert!(normalize(&query("method:sftp"), actor).is_err());
        assert!(normalize(&query("status:dangling"), actor).is_err());
        assert!(normalize(&query("workspace_id:not-a-uuid"), actor).is_err());
        assert!(normalize(&query("connected_after:last-tuesday"), actor).is_err());
        assert!(normalize(&query("username:"), actor).is_err());
        assert!(normalize(&query("organization:"), actor).is_err());
        // Bare text and unknown keys are contract breaks, not empty pages.
        assert!(normalize(&query("tunnel"), actor).is_err());
        assert!(normalize(&query("hostname:example"), actor).is_err());
        let limit = ConnectionQueryParams {
            limit: Some("0".to_owned()),
            ..Default::default()
        };
        assert!(normalize(&limit, actor).is_err());
        let limit = ConnectionQueryParams {
            limit: Some("9999".to_owned()),
            ..Default::default()
        };
        assert!(normalize(&limit, actor).is_err());
        let after = ConnectionQueryParams {
            after: Some("nonsense".to_owned()),
            ..Default::default()
        };
        assert!(normalize(&after, actor).is_err());
    }

    #[test]
    fn inverted_date_window_refuses() {
        let filters = normalize(
            &query("connected_after:2026-06-01T00:00:00Z connected_before:2026-01-01T00:00:00Z"),
            Uuid::new_v4(),
        );
        assert!(filters.is_err());
    }

    #[test]
    fn every_reference_method_is_accepted() {
        for method in METHODS {
            let (filters, _) = normalize(&query(&format!("method:{method}")), Uuid::new_v4())
                .expect("method in the CHECK vocabulary");
            assert_eq!(filters.method, Some(method));
        }
    }

    #[test]
    fn limit_and_cursor_bounds_apply() {
        let actor = Uuid::new_v4();
        let params = ConnectionQueryParams {
            limit: Some("200".to_owned()),
            ..Default::default()
        };
        let (filters, _) = normalize(&params, actor).expect("max limit accepted");
        assert_eq!(filters.limit, MAX_PAGE_SIZE);
        let params = ConnectionQueryParams {
            limit: Some("7".to_owned()),
            ..Default::default()
        };
        let (filters, _) = normalize(&params, actor).expect("in-range limit");
        assert_eq!(filters.limit, 7);
        // A well-formed cursor decodes into the keyset filter.
        let cursor = ConnectionCursor {
            time: Utc::now(),
            id: Uuid::now_v7(),
        };
        let params = ConnectionQueryParams {
            after: Some(cursor.encode()),
            ..Default::default()
        };
        let (filters, _) = normalize(&params, actor).expect("valid cursor");
        assert_eq!(filters.cursor.map(|c| c.id), Some(cursor.id));
    }
}
