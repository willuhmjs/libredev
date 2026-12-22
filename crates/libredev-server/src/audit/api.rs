//! Authenticated `GET /api/v1/audit/logs` search surface.

use std::collections::BTreeSet;

use axum::{
    Extension, Json,
    extract::{Query, State},
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{PgPool, Row as _};
use uuid::Uuid;

use super::{
    context::AuditAccess,
    event::{AuditEvent, AuditResourceType},
    store::{AUDIT_COUNT_CAP, AuditCursor, AuditFilters, AuditStore, MAX_PAGE_SIZE},
};
use crate::{
    ApiError, ApiResult, AppState,
    authn::{AuthContext, store::Role},
};

/// Raw query parameters. The `q` search string and direct filter fields are
/// both accepted; direct fields take precedence.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct AuditQueryParams {
    pub q: Option<String>,
    /// Page size. `page_size` is accepted as an alias.
    pub limit: Option<String>,
    pub page_size: Option<String>,
    /// Opaque keyset cursor. `next_page` is accepted as an alias.
    pub after: Option<String>,
    pub next_page: Option<String>,
    pub count_cap: Option<String>,
    pub actor: Option<String>,
    pub organization_id: Option<String>,
    pub organization: Option<String>,
    pub resource_type: Option<String>,
    pub resource_id: Option<String>,
    pub resource_target: Option<String>,
    pub action: Option<String>,
    pub username: Option<String>,
    pub me: Option<String>,
    pub email: Option<String>,
    pub date_from: Option<String>,
    pub date_to: Option<String>,
    pub build_reason: Option<String>,
    pub request_id: Option<String>,
}

/// Cursor-paginated response with the spec-capped pre-cursor total.
#[derive(Debug, Clone, Serialize)]
pub struct AuditListResponse {
    pub items: Vec<AuditEvent>,
    pub next_cursor: Option<String>,
    pub total: usize,
}

fn validation(field: impl Into<String>, detail: impl Into<String>) -> ApiError {
    ApiError::from(
        libredev_common::Error::validation("invalid audit query").with_validation(field, detail),
    )
}

fn internal(error: &impl ToString) -> ApiError {
    ApiError::from(
        libredev_common::Error::internal("Audit search failed.").with_detail(error.to_string()),
    )
}

fn forbidden() -> ApiError {
    ApiError::from(libredev_common::Error::forbidden(
        "You do not have permission to read audit logs.",
    ))
}

fn parse_time(field: &str, raw: &str) -> Result<DateTime<Utc>, ApiError> {
    DateTime::parse_from_rfc3339(raw)
        .map(|time| time.with_timezone(&Utc))
        .map_err(|_| validation(field, "expected an RFC 3339 timestamp"))
}

fn parse_uuid(field: &str, raw: &str) -> Result<Uuid, ApiError> {
    Uuid::parse_str(raw).map_err(|_| validation(field, "expected a UUID"))
}

fn nonempty<'a>(field: &str, raw: &'a str) -> Result<&'a str, ApiError> {
    (!raw.is_empty())
        .then_some(raw)
        .ok_or_else(|| validation(field, "must not be empty"))
}

/// Validate and normalize raw query parameters into store filters. `actor_id`
/// resolves the special `me` filter without conflating it with a literal
/// username.
///
/// # Errors
///
/// Returns a validation error naming the offending field.
pub fn normalize(params: &AuditQueryParams, actor_id: Uuid) -> Result<AuditFilters, ApiError> {
    let mut filters = AuditFilters::default();
    if let Some(query) = &params.q {
        for (key, value) in parse_search_query(query)? {
            apply_filter(&mut filters, &key, &value, actor_id)?;
        }
    }

    if let Some(raw) = &params.actor {
        filters.actor = Some(parse_uuid("actor", raw)?);
    }
    if let Some(raw) = &params.organization_id {
        filters.organization_id = Some(parse_uuid("organization_id", raw)?);
    }
    for (field, value) in [
        ("organization", params.organization.as_deref()),
        ("resource_type", params.resource_type.as_deref()),
        ("resource_id", params.resource_id.as_deref()),
        ("resource_target", params.resource_target.as_deref()),
        ("action", params.action.as_deref()),
        ("username", params.username.as_deref()),
        ("email", params.email.as_deref()),
        ("date_from", params.date_from.as_deref()),
        ("date_to", params.date_to.as_deref()),
        ("build_reason", params.build_reason.as_deref()),
        ("request_id", params.request_id.as_deref()),
    ] {
        if let Some(value) = value {
            apply_filter(&mut filters, field, value, actor_id)?;
        }
    }
    if let Some(raw) = &params.me {
        apply_filter(&mut filters, "me", raw, actor_id)?;
    }

    let limit = params.limit.as_deref().or(params.page_size.as_deref());
    if let Some(raw) = limit {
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
    if let Some(raw) = params.after.as_deref().or(params.next_page.as_deref()) {
        filters.cursor = Some(
            AuditCursor::decode(raw)
                .ok_or_else(|| validation("after", "expected a cursor token"))?,
        );
    }
    if let Some(raw) = &params.count_cap {
        let parsed = raw
            .parse::<usize>()
            .map_err(|_| validation("count_cap", "expected an integer"))?;
        if !(1..=AUDIT_COUNT_CAP).contains(&parsed) {
            return Err(validation(
                "count_cap",
                format!("must be between 1 and {AUDIT_COUNT_CAP}"),
            ));
        }
        filters.count_cap = parsed;
    }
    if let (Some(after), Some(before)) = (filters.after, filters.before)
        && after > before
    {
        return Err(validation("date_from", "must not be after `date_to`"));
    }
    Ok(filters)
}

fn parse_me_filter(field: &str, value: &str) -> Result<bool, ApiError> {
    match value {
        "" | "true" | "1" => Ok(true),
        "false" | "0" => Ok(false),
        _ => Err(validation(field, "expected true or false")),
    }
}

fn apply_filter(
    filters: &mut AuditFilters,
    key: &str,
    value: &str,
    actor_id: Uuid,
) -> Result<(), ApiError> {
    match key {
        "resource_type" => {
            filters.resource_type = Some(AuditResourceType::from(nonempty(key, value)?));
        }
        "resource_id" => {
            filters.resource_id = Some(nonempty(key, value)?.to_owned());
        }
        "resource_target" => {
            filters.resource_target = Some(value.to_owned());
        }
        "action" => {
            filters.action = Some(
                value
                    .parse()
                    .map_err(|_| validation(key, "unknown audit action"))?,
            );
        }
        "username" | "user" => {
            filters.username = Some(nonempty(key, value)?.to_owned());
        }
        "me" => {
            if parse_me_filter(key, value)? {
                filters.actor = Some(actor_id);
            }
        }
        "email" => filters.email = Some(nonempty(key, value)?.to_owned()),
        "organization" => {
            let value = nonempty(key, value)?;
            if let Ok(organization_id) = Uuid::parse_str(value) {
                filters.organization_id = Some(organization_id);
                filters.organization = None;
            } else {
                filters.organization = Some(value.to_owned());
                filters.organization_id = None;
            }
        }
        "date_from" => filters.after = Some(parse_time(key, value)?),
        "date_to" => filters.before = Some(parse_time(key, value)?),
        "build_reason" => {
            filters.build_reason = Some(nonempty(key, value)?.to_owned());
        }
        "request_id" => {
            filters.request_id = Some(nonempty(key, value)?.to_owned());
        }
        _ => {
            return Err(validation("q", format!("unknown filter `{key}`")));
        }
    }
    Ok(())
}

/// Parse whitespace-separated `key:value` and `key=value` terms. Quoted values
/// may contain whitespace and backslash escapes.
fn parse_search_query(query: &str) -> Result<Vec<(String, String)>, ApiError> {
    let characters = query.chars().collect::<Vec<_>>();
    let mut terms = Vec::new();
    let mut index = 0;
    while index < characters.len() {
        while index < characters.len() && characters[index].is_whitespace() {
            index += 1;
        }
        if index == characters.len() {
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
        if key.is_empty() {
            return Err(validation("q", "expected a filter name"));
        }
        let mut value = String::new();
        if index < characters.len() && matches!(characters[index], ':' | '=') {
            index += 1;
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
        }
        terms.push((key, value));
    }
    Ok(terms)
}

/// Run an authorized search against a store.
///
/// # Errors
///
/// Returns query validation or store failures.
pub async fn list(
    store: &dyn AuditStore,
    params: AuditQueryParams,
    access: &AuditAccess,
) -> Result<AuditListResponse, ApiError> {
    let mut filters = normalize(&params, access.actor_id)?;
    filters.organization_scope = access.organization_scope().cloned();
    let page = store
        .search(&filters)
        .await
        .map_err(|error| internal(&error))?;
    Ok(AuditListResponse {
        items: page.audits,
        next_cursor: page.next_cursor.map(AuditCursor::encode),
        total: page.total,
    })
}

/// Route handler using the authentication extractor and resolved audit
/// permission. Organization access is pushed into the store query.
///
/// # Errors
///
/// Returns authentication, scope, authorization, query validation, or store
/// failures.
pub async fn list_route(
    State(state): State<AppState>,
    auth: AuthContext,
    access: Option<Extension<AuditAccess>>,
    Query(params): Query<AuditQueryParams>,
) -> ApiResult<Json<AuditListResponse>> {
    auth.require_scope("audit_log:read")?;
    let access = resolve_access(&state, &auth, access.map(|Extension(access)| access)).await?;
    list(state.audit.store(), params, &access).await.map(Json)
}

async fn resolve_access(
    state: &AppState,
    auth: &AuthContext,
    extension: Option<AuditAccess>,
) -> Result<AuditAccess, ApiError> {
    if let Some(access) = extension {
        return (access.actor_id == auth.user.id)
            .then_some(access)
            .ok_or_else(forbidden);
    }
    if let Some(pool) = &state.db
        && let Some(access) = database_access(pool, auth).await?
    {
        return Ok(access);
    }
    if auth.user.role == Role::Owner && state.db.is_none() {
        return Ok(AuditAccess::site_wide(auth.user.id));
    }
    Err(forbidden())
}

async fn database_access(
    pool: &PgPool,
    auth: &AuthContext,
) -> Result<Option<AuditAccess>, ApiError> {
    let rows = sqlx::query(
        "SELECT r.name, r.organization_id AS role_organization,
                ra.organization_id AS assignment_organization,
                rg.level, rg.effect, rg.resource_type, rg.action
         FROM role_assignments ra
         JOIN roles r ON r.id = ra.role_id AND r.deleted_at IS NULL
         LEFT JOIN role_grants rg ON rg.role_id = r.id
         WHERE ra.user_id = $1",
    )
    .bind(auth.user.id)
    .fetch_all(pool)
    .await
    .map_err(|error| internal(&error))?;

    let mut site_allow = auth.user.role == Role::Owner;
    let mut site_deny = false;
    let mut organization_allow = BTreeSet::new();
    let mut organization_deny = BTreeSet::new();
    for row in rows {
        let name: String = row.try_get("name").map_err(|error| internal(&error))?;
        let role_organization: Option<Uuid> = row
            .try_get("role_organization")
            .map_err(|error| internal(&error))?;
        let assignment_organization: Uuid = row
            .try_get("assignment_organization")
            .map_err(|error| internal(&error))?;
        let organization =
            role_organization.filter(|organization| *organization == assignment_organization);
        let site = role_organization.is_none();
        if site && matches!(name.as_str(), "owner" | "auditor") {
            site_allow = true;
        }
        if organization.is_some() && name == "organization-auditor" {
            organization_allow.insert(assignment_organization);
        }

        let level: Option<String> = row.try_get("level").map_err(|error| internal(&error))?;
        let effect: Option<String> = row.try_get("effect").map_err(|error| internal(&error))?;
        let resource_type: Option<String> = row
            .try_get("resource_type")
            .map_err(|error| internal(&error))?;
        let action: Option<String> = row.try_get("action").map_err(|error| internal(&error))?;
        let (Some(level), Some(effect), Some(resource_type), Some(action)) =
            (level, effect, resource_type, action)
        else {
            continue;
        };
        if !matches!(resource_type.as_str(), "*" | "audit_log")
            || !matches!(action.as_str(), "*" | "read")
        {
            continue;
        }
        let deny = effect == "deny";
        if site && level == "site" {
            if deny {
                site_deny = true;
            } else {
                site_allow = true;
            }
        } else if let Some(organization) = organization
            && level == "org"
        {
            if deny {
                organization_deny.insert(organization);
            } else {
                organization_allow.insert(organization);
            }
        }
    }
    if site_deny {
        return Ok(None);
    }
    if site_allow {
        return Ok(Some(AuditAccess::site_wide(auth.user.id)));
    }
    let organization_ids = organization_allow
        .difference(&organization_deny)
        .copied()
        .collect::<BTreeSet<_>>();
    Ok((!organization_ids.is_empty())
        .then(|| AuditAccess::for_organizations(auth.user.id, organization_ids)))
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::audit::{
        AuditAction, AuditRecorder, AuditResource, AuditUser, InMemoryStore,
        event::AuditOrganizationRef,
    };
    use axum::{
        Router,
        body::Body,
        http::{Request, StatusCode},
        response::Response,
    };
    use tower::ServiceExt;

    #[test]
    fn normalize_accepts_spec_filters_and_cursor_pagination() {
        let actor = Uuid::new_v4();
        // The cursor wire shape is microsecond precision (`encode` truncates
        // with `timestamp_micros`); a nanosecond clock reading (Linux) would
        // never survive the round trip, so build the cursor at the codec's
        // own resolution.
        let cursor = AuditCursor {
            time: DateTime::<Utc>::from_timestamp_micros(Utc::now().timestamp_micros())
                .expect("in-range micros"),
            id: Uuid::new_v4(),
        };
        let params = AuditQueryParams {
            q: Some(
                "resource_type:workspace resource_id:\"build 7\" action:write me:true \
                 email:ada@example.com organization:engineering date_from:2026-01-01T00:00:00Z \
                 date_to:2026-02-01T00:00:00Z build_reason:initiator request_id:request-1"
                    .to_owned(),
            ),
            limit: Some("25".to_owned()),
            after: Some(cursor.encode()),
            ..AuditQueryParams::default()
        };
        let filters = normalize(&params, actor).expect("valid query");
        assert_eq!(filters.resource_type, Some(AuditResourceType::Workspace));
        assert_eq!(filters.resource_id.as_deref(), Some("build 7"));
        assert_eq!(filters.action, Some(AuditAction::Write));
        assert_eq!(filters.actor, Some(actor));
        assert_eq!(filters.organization.as_deref(), Some("engineering"));
        assert_eq!(filters.build_reason.as_deref(), Some("initiator"));
        assert_eq!(filters.cursor, Some(cursor));
        assert_eq!(filters.limit, 25);

        let literal = normalize(
            &AuditQueryParams {
                username: Some("me".to_owned()),
                ..AuditQueryParams::default()
            },
            actor,
        )
        .expect("literal username");
        assert_eq!(literal.username.as_deref(), Some("me"));
        assert_eq!(literal.actor, None);
        let disabled = normalize(
            &AuditQueryParams {
                q: Some("me:false".to_owned()),
                ..AuditQueryParams::default()
            },
            actor,
        )
        .expect("disabled me filter");
        assert_eq!(disabled.actor, None);

        assert!(
            normalize(
                &AuditQueryParams {
                    q: Some("action:connect".to_owned()),
                    ..AuditQueryParams::default()
                },
                actor,
            )
            .is_err()
        );
        assert!(
            normalize(
                &AuditQueryParams {
                    limit: Some("256".to_owned()),
                    ..AuditQueryParams::default()
                },
                actor,
            )
            .is_err()
        );
    }

    fn event(actor: Uuid, organization: Uuid, day: i64) -> AuditEvent {
        AuditEvent::background(
            AuditAction::Create,
            AuditResource::new(AuditResourceType::Workspace, format!("workspace-{day}"))
                .in_organization(organization),
        )
        .with_time(DateTime::from_timestamp(1_700_000_000 + day * 86_400, 0).expect("time"))
        .with_actor(AuditUser {
            id: actor,
            username: "ada".to_owned(),
            name: "Ada".to_owned(),
            avatar_url: String::new(),
            email: "ada@example.com".to_owned(),
            status: "active".to_owned(),
        })
        .with_organization_ref(AuditOrganizationRef {
            id: organization,
            name: "engineering".to_owned(),
            display_name: String::new(),
        })
    }

    #[tokio::test]
    async fn list_enforces_org_scope_and_resolves_me() {
        let store = InMemoryStore::new();
        let actor = Uuid::new_v4();
        let allowed = Uuid::new_v4();
        let other = Uuid::new_v4();
        store.record(&event(actor, allowed, 1)).await.expect("seed");
        store.record(&event(actor, other, 2)).await.expect("seed");
        let access = AuditAccess::for_organizations(actor, BTreeSet::from([allowed]));
        let response = list(
            &store,
            AuditQueryParams {
                q: Some("me:true".to_owned()),
                ..AuditQueryParams::default()
            },
            &access,
        )
        .await
        .expect("search");
        assert_eq!(response.total, 1);
        assert_eq!(response.items.len(), 1);
        assert_eq!(response.items[0].organization_id, Some(allowed));
    }

    async fn member_app(
        store: Arc<InMemoryStore>,
        organization_ids: Option<BTreeSet<Uuid>>,
        scopes: &[&str],
    ) -> (Router, String, Uuid) {
        use crate::authn::{
            AuthService, InMemoryAuthStore,
            passwords::{Argon2Params, PasswordHasher},
            store::{Amr, AuthMethod, AuthStore, NewToken, Role, TokenKind},
            tokens::{self, TokenHasher},
        };

        let config = libredev_config::Deployment::default();
        let auth_store = Arc::new(InMemoryAuthStore::new());
        let user = auth_store
            .create_user("ada@example.com", "ada", "not-used", Role::Member)
            .await
            .expect("user");
        let token_hasher = TokenHasher::test_default();
        let service = AuthService::with_hashers(
            auth_store.clone(),
            &config,
            // Production password parameters (spec 18 section 6 item 2):
            // this helper authenticates by token, so the password hasher
            // never runs, and test defaults must never sit in audit-side
            // construction (spec 35 section 3.4).
            PasswordHasher::new(Argon2Params::default()),
            token_hasher.clone(),
        );
        let (id, secret, token) = tokens::mint("pat").expect("mint token");
        let hashed_secret = token_hasher.hash_secret(&secret).expect("hash token");
        auth_store
            .create_token(
                &id,
                NewToken {
                    user_id: user.id,
                    kind: TokenKind::Pat,
                    hashed_secret,
                    scopes: scopes.iter().map(|scope| (*scope).to_owned()).collect(),
                    name: "audit-test".to_owned(),
                    lifetime_secs: 3600,
                    absolute_lifetime_secs: Some(3600),
                    auth_method: AuthMethod::Password,
                    amr: Amr::PWD,
                    pending_mfa: false,
                    csrf_token: None,
                },
            )
            .await
            .expect("token");

        let recorder = AuditRecorder::new(store).without_exporters();
        let state = AppState::new(config).with_audit(Arc::new(recorder));
        let api = crate::router::api_router_with_auth(&state, service);
        let app = Router::new().nest("/api/v1", api);
        let app = match organization_ids {
            Some(organization_ids) => app.layer(Extension(AuditAccess::for_organizations(
                user.id,
                organization_ids,
            ))),
            None => app,
        };
        (app.with_state(state), token, user.id)
    }

    async fn get(app: &Router, token: Option<&str>) -> Response {
        let mut request = Request::builder().uri("/api/v1/audit/logs?q=me:true");
        if let Some(token) = token {
            request = request.header("authorization", format!("Bearer {token}"));
        }
        app.clone()
            .oneshot(request.body(Body::empty()).expect("request"))
            .await
            .expect("response")
    }

    #[tokio::test]
    async fn mounted_route_authenticates_checks_scope_and_applies_org_scope() {
        let store = Arc::new(InMemoryStore::new());
        let allowed = Uuid::new_v4();
        let other = Uuid::new_v4();
        let (app, token, actor) = member_app(
            store.clone(),
            Some(BTreeSet::from([allowed])),
            &["audit_log:read"],
        )
        .await;
        store.record(&event(actor, allowed, 1)).await.expect("seed");
        store.record(&event(actor, other, 2)).await.expect("seed");

        assert_eq!(get(&app, None).await.status(), StatusCode::UNAUTHORIZED);
        let response = get(&app, Some(&token)).await;
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(response.into_body(), 64 * 1024)
            .await
            .expect("body");
        let body: serde_json::Value = serde_json::from_slice(&bytes).expect("JSON");
        assert_eq!(body["total"], 1);
        assert_eq!(body["items"].as_array().expect("items").len(), 1);
        assert_eq!(body["items"][0]["organization"]["id"], allowed.to_string());

        let (app, token, _) = member_app(
            Arc::new(InMemoryStore::new()),
            Some(BTreeSet::from([allowed])),
            &["audit:read"],
        )
        .await;
        assert_eq!(
            get(&app, Some(&token)).await.status(),
            StatusCode::FORBIDDEN
        );

        let (app, token, _) =
            member_app(Arc::new(InMemoryStore::new()), None, &["audit_log:read"]).await;
        assert_eq!(
            get(&app, Some(&token)).await.status(),
            StatusCode::FORBIDDEN
        );
    }
}
