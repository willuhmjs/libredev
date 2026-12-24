//! Template sharing API: `GET`/`PUT`/`DELETE /templates/{id}/permissions`
//! plus `GET /templates/{id}/permissions/principals` (eligible-principal
//! discovery for the picker, `reports/template-acl-principal-discovery.md`).
//!
//! The template twin of [`crate::workspaces::sharing`], managing the
//! `templates` row's `user_acl` / `group_acl` jsonb columns through the
//! [`crate::acl`] helpers. Gates match the template lifecycle lane:
//!
//! - The engine decides every read and mutation, with the creator-owner
//!   floor the lifecycle/control surfaces use (a `User`-level template
//!   wildcard that fires only on rows the caller created).
//! - Mutations require `Action::Share`; readable-but-ungranted answers 403,
//!   invisible templates 404.
//! - Escalation guard: a PUT may only hand out actions the caller holds on
//!   this same template.
//! - Organization boundary: grant targets must be live rows inside the
//!   template's organization (active, member users; live groups).
//! - Principal discovery (`GET .../permissions/principals`) is gated by
//!   `Action::Update` under the same resolver (mutating authority, not mere
//!   visibility: sharing is still decided exclusively by `Share`), carries
//!   the same `template:manage` token-scope ceiling as the mutations, and
//!   returns only the restricted id/handle/display-name projection — never
//!   the general user directory, whose site-wide user-read authority this
//!   endpoint deliberately does not consult. The search is bounded, rows
//!   are keyset-paginated, and the organization is always the template's.
//!
//! Like the catalog/lifecycle lanes, the route works against the SQL pool
//! directly (the ACL columns are plain row data; the store abstraction only
//! fronts the metadata/versions surface) and stays mountable without the
//! optional `TemplateStoreHandle` extension.

use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, Query, State};
use axum::routing::get;
use axum::{Json, Router};
use libredev_types::Page;
use libredev_types::template_principals::{
    EligiblePrincipal, TEMPLATE_PRINCIPALS_DEFAULT_PAGE_SIZE, TEMPLATE_PRINCIPALS_MAX_PAGE_SIZE,
    TEMPLATE_PRINCIPALS_MAX_SEARCH_LEN,
};
use serde::Deserialize;
use serde_json::json;
use sqlx::PgPool;
use uuid::Uuid;

use crate::acl::{
    self, PermissionMutation, PermissionsView, PrincipalKind, TEMPLATE_SHARE_ACTIONS,
    acl_remove_entry, acl_set_entry, grants_from_columns, principal_is_eligible, render_grants,
};
use crate::audit::{AuditAction, AuditEvent, AuditResource, AuditResourceType};
use crate::authn::AuthContext;
use crate::authn::store::Role;
use crate::authorization::model::{Action, Grant, Level, Resource, resources};
use crate::authorization::{Acl, Authz, evaluate};
use crate::backfill::users::{discovery_pattern, search_active_members, search_org_groups};
use crate::workspaces::store::{TemplateRow, fetch_template};
use crate::{ApiError, AppState, authorization};

/// The template sharing routes (paths relative to `/api/v1`), merged into
/// the catalog router at `templates_routes`.
pub fn routes() -> Router<AppState> {
    Router::new()
        .route(
            "/templates/{template_id}/permissions",
            get(list_permissions)
                .put(add_permission)
                .delete(remove_permission),
        )
        .route(
            "/templates/{template_id}/permissions/principals",
            get(list_eligible_principals),
        )
}

/// `GET /templates/{id}/permissions`.
async fn list_permissions(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(template_id): Path<Uuid>,
) -> Result<Json<PermissionsView>, ApiError> {
    auth.require_scope("read")?;
    let pool = pool(&state)?;
    let row = fetch(&pool, template_id).await?;
    authorize(&pool, &auth, &row, Action::Read).await?;
    Ok(Json(view(&pool, &row, &auth).await?))
}

async fn add_permission(
    State(state): State<AppState>,
    auth: AuthContext,
    parts: axum::http::request::Parts,
    Path(template_id): Path<Uuid>,
    body: Result<Json<PermissionMutation>, JsonRejection>,
) -> Result<Json<PermissionsView>, ApiError> {
    let body = parse_body(body, "template permission")?;
    auth.require_scope("template:manage")?;
    mutate(state, auth, parts, template_id, body, true).await
}

async fn remove_permission(
    State(state): State<AppState>,
    auth: AuthContext,
    parts: axum::http::request::Parts,
    Path(template_id): Path<Uuid>,
    body: Result<Json<PermissionMutation>, JsonRejection>,
) -> Result<Json<PermissionsView>, ApiError> {
    let body = parse_body(body, "template permission removal")?;
    auth.require_scope("template:manage")?;
    mutate(state, auth, parts, template_id, body, false).await
}

/// Query parameters for `GET /templates/{id}/permissions/principals`. Kept
/// as raw strings so every rejection is a spec-17 validation envelope
/// naming the field (the user-directory list surface uses the same idiom).
#[derive(Debug, Deserialize)]
pub struct ListPrincipalsQuery {
    /// `"user"` (default) or `"group"`.
    pub kind: Option<String>,
    /// Bounded substring search (users: username/full name; groups:
    /// name/display name — never email).
    pub q: Option<String>,
    /// Page size, `1..=50`; default 20.
    pub limit: Option<String>,
    /// Opaque keyset cursor from a previous `next_cursor`.
    pub after: Option<String>,
}

/// Validated picker page request.
#[derive(Debug, PartialEq, Eq)]
struct ParsedPrincipalsQuery {
    kind: PrincipalKind,
    pattern: Option<String>,
    limit: i64,
    after: Option<Uuid>,
}

/// `GET /templates/{id}/permissions/principals`: the bounded,
/// update-gated, organization-scoped enumeration that feeds the sharing
/// picker. Rows satisfy the grant-eligibility rule by construction (the
/// shared projection queries in [`crate::backfill::users`]), so a row
/// picked here passes the PUT validator.
async fn list_eligible_principals(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(template_id): Path<Uuid>,
    Query(query): Query<ListPrincipalsQuery>,
) -> Result<Json<Page<EligiblePrincipal>>, ApiError> {
    // The same token-scope ceiling the sharing mutations carry: a
    // credential that cannot manage this row's ACL cannot enumerate the
    // organization directory through this surface.
    auth.require_scope("template:manage")?;
    let pool = pool(&state)?;
    let row = fetch(&pool, template_id).await?;
    // Mutating authority, not mere visibility: template `update` gates the
    // picker (readable-but-ungranted 403, invisible 404). Sharing itself
    // stays decided exclusively by `Share` on the mutations below, and no
    // user-resource read authority is consulted anywhere on this path.
    authorize(&pool, &auth, &row, Action::Update).await?;
    let parsed = parse_principals_query(query)?;
    // One extra row is the has-more probe; it never leaves the handler.
    let probe = parsed.limit + 1;
    let mut items = match parsed.kind {
        PrincipalKind::User => {
            search_active_members(
                &pool,
                row.organization_id,
                parsed.pattern.as_deref(),
                parsed.after,
                probe,
            )
            .await?
        }
        PrincipalKind::Group => {
            search_org_groups(
                &pool,
                row.organization_id,
                parsed.pattern.as_deref(),
                parsed.after,
                probe,
            )
            .await?
        }
    };
    let has_more = i64::try_from(items.len()).unwrap_or(i64::MAX) > parsed.limit;
    items.truncate(usize::try_from(parsed.limit).unwrap_or(items.len()));
    let next_cursor = has_more
        .then(|| items.last())
        .flatten()
        .map(|principal| principal.principal_id.simple().to_string());
    Ok(Json(Page { items, next_cursor }))
}

fn discovery_validation(field: &str, detail: impl Into<String>) -> ApiError {
    ApiError::from(
        libredev_common::Error::validation("Invalid principal discovery query.")
            .with_validation(field, detail),
    )
}

fn parse_principals_query(query: ListPrincipalsQuery) -> Result<ParsedPrincipalsQuery, ApiError> {
    let kind = match query
        .kind
        .as_deref()
        .map(str::trim)
        .filter(|raw| !raw.is_empty())
    {
        None | Some("user") => PrincipalKind::User,
        Some("group") => PrincipalKind::Group,
        Some(_) => {
            return Err(discovery_validation(
                "kind",
                "expected \"user\" or \"group\"",
            ));
        }
    };
    let limit = match query
        .limit
        .as_deref()
        .map(str::trim)
        .filter(|raw| !raw.is_empty())
    {
        None => i64::from(TEMPLATE_PRINCIPALS_DEFAULT_PAGE_SIZE),
        Some(raw) => {
            let parsed = raw
                .parse::<i64>()
                .map_err(|_| discovery_validation("limit", "expected an integer"))?;
            if !(1..=i64::from(TEMPLATE_PRINCIPALS_MAX_PAGE_SIZE)).contains(&parsed) {
                return Err(discovery_validation(
                    "limit",
                    format!("must be between 1 and {TEMPLATE_PRINCIPALS_MAX_PAGE_SIZE}"),
                ));
            }
            parsed
        }
    };
    let pattern = query
        .q
        .as_deref()
        .map(|raw| {
            if raw.trim().chars().count() > TEMPLATE_PRINCIPALS_MAX_SEARCH_LEN {
                return Err(discovery_validation(
                    "q",
                    format!("must be at most {TEMPLATE_PRINCIPALS_MAX_SEARCH_LEN} characters"),
                ));
            }
            Ok(discovery_pattern(raw))
        })
        .transpose()?;
    let after = query
        .after
        .as_deref()
        .map(str::trim)
        .filter(|raw| !raw.is_empty())
        .map(|raw| {
            Uuid::parse_str(raw)
                .map_err(|_| discovery_validation("after", "expected a cursor token"))
        })
        .transpose()?;
    Ok(ParsedPrincipalsQuery {
        kind,
        pattern,
        limit,
        after,
    })
}

fn pool(state: &AppState) -> Result<PgPool, ApiError> {
    state.db.clone().ok_or_else(|| {
        ApiError::from(libredev_common::Error::unavailable(
            "The template API requires a database connection.",
        ))
    })
}

fn parse_body(
    body: Result<Json<PermissionMutation>, JsonRejection>,
    noun: &str,
) -> Result<PermissionMutation, ApiError> {
    body.map_err(|error| {
        ApiError::from(
            libredev_common::Error::validation(format!(
                "Request body must be a valid {noun} document."
            ))
            .with_detail(error.body_text()),
        )
    })
    .map(|Json(body)| body)
}

async fn fetch(pool: &PgPool, template_id: Uuid) -> Result<TemplateRow, ApiError> {
    fetch_template(pool, template_id)
        .await
        .map_err(ApiError::from)?
        .ok_or_else(|| ApiError::from(libredev_common::Error::not_found()))
}

/// The template resource built from authoritative row facts.
fn template_resource(row: &TemplateRow) -> Resource {
    Resource::new(resources::TEMPLATE)
        .with_id(row.id)
        .with_owner(row.created_by)
        .in_org(row.organization_id)
        .with_acl(Acl::from_columns(&row.user_acl, &row.group_acl))
}

/// Resolve the caller with the creator-owner floor (identical grant shape
/// to the lifecycle/control surfaces).
async fn resolve_with_owner_floor(
    pool: &PgPool,
    auth: &AuthContext,
) -> Result<crate::authorization::ResolvedActor, ApiError> {
    let mut resolved = Authz::new(pool.clone())
        .resolve_user(auth.user.id, auth.user.role == Role::Owner)
        .await
        .map_err(crate::authorization::ResolveError::into_api_error)?;
    resolved.actor.scope = auth.authorization_scope();
    resolved
        .grants
        .push(Grant::allow(Level::User, resources::TEMPLATE, "*", None));
    Ok(resolved)
}

/// Existence-hiding action gate: allow passes; a readable row with a denied
/// action answers 403; everything else 404. Shared by every verb on this
/// surface, so the discovery route inherits the exact mutation-lane
/// 403-vs-404 behavior.
async fn authorize(
    pool: &PgPool,
    auth: &AuthContext,
    row: &TemplateRow,
    action: Action,
) -> Result<(), ApiError> {
    let resolved = resolve_with_owner_floor(pool, auth).await?;
    let resource = template_resource(row);
    let allowed = evaluate(&resolved.actor, &resolved.grants, action, &resource).is_allow();
    let readable = action == Action::Read
        || evaluate(&resolved.actor, &resolved.grants, Action::Read, &resource).is_allow();
    existence_gate(allowed, readable, action)
}

/// The pure half of [`authorize`], so the disclosure rule is testable
/// without storage: allow passes; a readable row with a denied action
/// answers 403; everything else 404 (reads never leak existence).
fn existence_gate(allowed: bool, readable: bool, action: Action) -> Result<(), ApiError> {
    if allowed {
        return Ok(());
    }
    if action != Action::Read && readable {
        return Err(ApiError::from(libredev_common::Error::forbidden(format!(
            "You do not have permission to {} this template.",
            action.as_str()
        ))));
    }
    Err(ApiError::from(libredev_common::Error::not_found()))
}

#[allow(clippy::too_many_lines)] // One linear pipeline: gate, guard, eligibility, write, audit.
async fn mutate(
    state: AppState,
    auth: AuthContext,
    parts: axum::http::request::Parts,
    template_id: Uuid,
    body: PermissionMutation,
    is_grant: bool,
) -> Result<Json<PermissionsView>, ApiError> {
    let parsed = body.parse(TEMPLATE_SHARE_ACTIONS, is_grant)?;
    let pool = pool(&state)?;
    let mut row = fetch(&pool, template_id).await?;
    authorize(&pool, &auth, &row, Action::Share).await?;

    if is_grant {
        // Escalation guard: hand out only actions the caller holds here.
        let resolved = resolve_with_owner_floor(&pool, &auth).await?;
        let resource = template_resource(&row);
        for action in parsed.actions.as_deref().unwrap_or_default() {
            let Ok(action) = action.parse::<Action>() else {
                continue;
            };
            if authorization::evaluate(&resolved.actor, &resolved.grants, action, &resource)
                .is_deny()
            {
                return Err(ApiError::from(libredev_common::Error::forbidden(format!(
                    "You cannot grant \"{action}\" because you do not hold it on this template."
                ))));
            }
        }
        if !principal_is_eligible(&pool, parsed.kind, parsed.principal, row.organization_id).await?
        {
            return Err(ApiError::from(
                libredev_common::Error::validation("Invalid sharing request.").with_validation(
                    "principal_id",
                    "the target is not an eligible sharing principal for this template's organization",
                ),
            ));
        }
    }

    let before_user = row.user_acl.clone();
    let before_group = row.group_acl.clone();
    let grant_actions = parsed.actions.clone().unwrap_or_default();
    let (user_column, group_column) = match (parsed.kind, is_grant) {
        (PrincipalKind::User, true) => (
            acl_set_entry(&row.user_acl, parsed.principal, &grant_actions),
            row.group_acl.clone(),
        ),
        (PrincipalKind::Group, true) => (
            row.user_acl.clone(),
            acl_set_entry(&row.group_acl, parsed.principal, &grant_actions),
        ),
        (PrincipalKind::User, false) => (
            acl_remove_entry(
                &row.user_acl,
                parsed.principal,
                parsed.actions.as_deref(),
                TEMPLATE_SHARE_ACTIONS,
            ),
            row.group_acl.clone(),
        ),
        (PrincipalKind::Group, false) => (
            row.user_acl.clone(),
            acl_remove_entry(
                &row.group_acl,
                parsed.principal,
                parsed.actions.as_deref(),
                TEMPLATE_SHARE_ACTIONS,
            ),
        ),
    };

    let updated = sqlx::query(
        "UPDATE templates SET user_acl = $2, group_acl = $3, updated_at = now()
         WHERE id = $1 AND deleted_at IS NULL",
    )
    .bind(template_id)
    .bind(&user_column)
    .bind(&group_column)
    .execute(&pool)
    .await
    .map_err(acl::internal)?;
    if updated.rows_affected() == 0 {
        return Err(ApiError::from(libredev_common::Error::not_found()));
    }

    let event = AuditEvent::from_auth(
        &parts,
        &auth,
        if is_grant {
            AuditAction::Write
        } else {
            AuditAction::Delete
        },
        AuditResource::new(AuditResourceType::Template, template_id.to_string())
            .with_target(row.name.clone()),
    )
    .with_organization(row.organization_id)
    .with_optional_diff(
        Some(&json!({ "user_acl": before_user, "group_acl": before_group })),
        Some(&json!({ "user_acl": user_column, "group_acl": group_column })),
    )
    .with_additional(json!({
        "change": if is_grant { "permission_grant" } else { "permission_revoke" },
        "principal_type": parsed.kind.as_str(),
        "principal_id": parsed.principal.to_string(),
        "actions": parsed.actions,
    }));
    crate::users::record_audit(&state.audit, &event).await?;

    row.user_acl = user_column;
    row.group_acl = group_column;
    Ok(Json(view(&pool, &row, &auth).await?))
}

/// Shared render: resolved grants plus the caller-specific `can_manage`.
async fn view(
    pool: &PgPool,
    row: &TemplateRow,
    auth: &AuthContext,
) -> Result<PermissionsView, ApiError> {
    let grants = render_grants(pool, &grants_from_columns(&row.user_acl, &row.group_acl)).await?;
    let resolved = resolve_with_owner_floor(pool, auth).await?;
    let can_manage = authorization::evaluate(
        &resolved.actor,
        &resolved.grants,
        Action::Share,
        &template_resource(row),
    )
    .is_allow()
        && auth
            .token
            .scopes
            .iter()
            .any(|scope| scope == "libredev:all" || scope == "template:manage");
    Ok(PermissionsView {
        grants,
        can_manage,
        available_actions: acl::action_names(TEMPLATE_SHARE_ACTIONS),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::authorization::Scope;
    use crate::authorization::model::Actor;

    fn row(owner: Uuid, organization: Uuid) -> TemplateRow {
        TemplateRow {
            id: Uuid::now_v7(),
            organization_id: organization,
            created_by: owner,
            user_acl: json!({}),
            group_acl: json!({}),
            name: "docker".to_owned(),
            provisioner: "terraform".to_owned(),
            active_version_id: None,
            default_ttl_ms: 0,
            allow_user_autostart: false,
            allow_user_autostop: false,
            allow_renames: false,
            deprecated_reason: String::new(),
        }
    }

    fn member(id: Uuid, organizations: &[Uuid]) -> Actor {
        let mut actor = Actor::user(id);
        actor.memberships = organizations.to_vec();
        actor
    }

    fn query(
        kind: Option<&str>,
        q: Option<&str>,
        limit: Option<&str>,
        after: Option<&str>,
    ) -> ListPrincipalsQuery {
        ListPrincipalsQuery {
            kind: kind.map(str::to_owned),
            q: q.map(str::to_owned),
            limit: limit.map(str::to_owned),
            after: after.map(str::to_owned),
        }
    }

    #[test]
    fn discovery_requires_update_authority_not_mere_read() {
        let organization = Uuid::now_v7();
        let caller = Uuid::now_v7();
        let actor = member(caller, std::slice::from_ref(&organization));
        let resource = template_resource(&row(Uuid::now_v7(), organization));
        let read_only = vec![Grant::allow(
            Level::Org,
            resources::TEMPLATE,
            "read",
            Some(organization),
        )];
        assert!(evaluate(&actor, &read_only, Action::Read, &resource).is_allow());
        // A reader may view permissions but must not enumerate the org.
        assert!(evaluate(&actor, &read_only, Action::Update, &resource).is_deny());
        let mut with_update = read_only.clone();
        with_update.push(Grant::allow(
            Level::Org,
            resources::TEMPLATE,
            "update",
            Some(organization),
        ));
        assert!(evaluate(&actor, &with_update, Action::Update, &resource).is_allow());
    }

    #[test]
    fn creator_owner_floor_opens_discovery_only_for_own_rows() {
        let organization = Uuid::now_v7();
        let creator = Uuid::now_v7();
        let actor = member(creator, std::slice::from_ref(&organization));
        // The synthetic floor grant `resolve_with_owner_floor` appends.
        let grants = vec![Grant::allow(Level::User, resources::TEMPLATE, "*", None)];
        assert!(
            evaluate(
                &actor,
                &grants,
                Action::Update,
                &template_resource(&row(creator, organization))
            )
            .is_allow()
        );
        // Someone else's row in the same org: the floor never fires, and
        // the handler's gate then answers 403 (readable) or 404.
        let foreign = template_resource(&row(Uuid::now_v7(), organization));
        assert!(evaluate(&actor, &grants, Action::Update, &foreign).is_deny());
    }

    #[test]
    fn discovery_stays_inside_the_templates_organization() {
        let template_org = Uuid::now_v7();
        let home_org = Uuid::now_v7();
        let caller = Uuid::now_v7();
        let actor = member(caller, std::slice::from_ref(&home_org));
        // The caller holds template update — but only in their own org.
        let grants = vec![Grant::allow(
            Level::Org,
            resources::TEMPLATE,
            "update",
            Some(home_org),
        )];
        // A template in another organization does not see that grant fire:
        // the gate answers with the generic invisible-404, and the picker
        // (bound to the row's org in the projection queries) can never be
        // asked about a foreign tenant.
        let foreign = template_resource(&row(Uuid::now_v7(), template_org));
        assert!(evaluate(&actor, &grants, Action::Update, &foreign).is_deny());
        let home = template_resource(&row(Uuid::now_v7(), home_org));
        assert!(evaluate(&actor, &grants, Action::Update, &home).is_allow());
    }

    #[test]
    fn restricted_pat_scope_caps_discovery_below_role_authority() {
        let organization = Uuid::now_v7();
        let caller = Uuid::now_v7();
        let mut actor = member(caller, std::slice::from_ref(&organization));
        let grants = vec![Grant::allow(
            Level::Org,
            resources::TEMPLATE,
            "update",
            Some(organization),
        )];
        let resource = template_resource(&row(Uuid::now_v7(), organization));
        // A role-permitted updater whose token only carries the read pair
        // is capped by the scope intersection: no directory harvest with a
        // read-only PAT.
        actor.scope = Some(Scope {
            name: "pat:read".to_owned(),
            allow: vec![(resources::TEMPLATE.to_owned(), "read".to_owned())],
            resources: Vec::new(),
            any_resource: true,
        });
        assert!(evaluate(&actor, &grants, Action::Read, &resource).is_allow());
        assert!(evaluate(&actor, &grants, Action::Update, &resource).is_deny());
        // The `template:manage` pair covers the update gate.
        actor.scope = Some(Scope {
            name: "pat:template-manage".to_owned(),
            allow: vec![(resources::TEMPLATE.to_owned(), "update".to_owned())],
            resources: Vec::new(),
            any_resource: true,
        });
        assert!(evaluate(&actor, &grants, Action::Update, &resource).is_allow());
        // Only a fully unrestricted credential rides with `scope: None`.
        actor.scope = None;
        assert!(evaluate(&actor, &grants, Action::Update, &resource).is_allow());
    }

    #[test]
    fn existence_gate_hides_invisible_rows_and_names_manage_denials() {
        assert!(existence_gate(true, true, Action::Update).is_ok());
        // Readable but not an updater: the mutation-lane 403 (the panel
        // already sees the row through GET permissions).
        let forbidden =
            existence_gate(false, true, Action::Update).expect_err("readable denial answers 403");
        assert_eq!(forbidden.code(), "FORBIDDEN");
        // Invisible: 404, never a disclosure 403 — also for plain reads.
        let invisible =
            existence_gate(false, false, Action::Update).expect_err("invisible row answers 404");
        assert_eq!(invisible.code(), "NOT_FOUND");
        let unread =
            existence_gate(false, false, Action::Read).expect_err("unreadable read answers 404");
        assert_eq!(unread.code(), "NOT_FOUND");
    }

    #[test]
    fn mutation_escalation_stays_outside_the_picker_and_the_grant_vocabulary() {
        // Preserved lane invariant: discovering/principal-granting never
        // concedes sharing authority. A peer granted the full grantable
        // set through the picker can act on the row but can never manage
        // its ACL further.
        assert!(!TEMPLATE_SHARE_ACTIONS.contains(&Action::Share));
        let organization = Uuid::now_v7();
        let grantee = Uuid::now_v7();
        let mut shared = row(Uuid::now_v7(), organization);
        shared.user_acl = json!({ grantee.to_string(): ["read", "update", "delete"] });
        let resource = template_resource(&shared);
        let actor = member(grantee, std::slice::from_ref(&organization));
        let no_roles: Vec<Grant> = Vec::new();
        assert!(evaluate(&actor, &no_roles, Action::Update, &resource).is_allow());
        assert!(evaluate(&actor, &no_roles, Action::Share, &resource).is_deny());
        // And a read-only ACL row cannot hand out even `update`: the PUT
        // escalation guard's evaluation denies what the caller lacks.
        let weak = Uuid::now_v7();
        let mut read_only = row(Uuid::now_v7(), organization);
        read_only.user_acl = json!({ weak.to_string(): ["read"] });
        let weak_actor = member(weak, std::slice::from_ref(&organization));
        let weak_resource = template_resource(&read_only);
        assert!(evaluate(&weak_actor, &no_roles, Action::Read, &weak_resource).is_allow());
        assert!(evaluate(&weak_actor, &no_roles, Action::Update, &weak_resource).is_deny());
    }

    #[test]
    fn picker_defaults_are_user_scoped_first_page() {
        let parsed = parse_principals_query(query(None, None, None, None)).expect("defaults");
        assert_eq!(parsed.kind, PrincipalKind::User);
        assert_eq!(parsed.pattern, None);
        assert_eq!(parsed.limit, 20);
        assert_eq!(parsed.after, None);
        let groups =
            parse_principals_query(query(Some("group"), None, None, None)).expect("groups");
        assert_eq!(groups.kind, PrincipalKind::Group);
    }

    #[test]
    fn picker_bounds_reject_oversized_pages_searches_and_cursors() {
        // limit: the endpoint is bounded, never unbounded, never zero.
        for raw in ["0", "-1", "51", "100", "many"] {
            let error = parse_principals_query(query(None, None, Some(raw), None))
                .expect_err("bounded page size");
            assert_eq!(error.code(), "VALIDATION_FAILED", "limit {raw}");
        }
        assert_eq!(
            parse_principals_query(query(None, None, Some("50"), None))
                .expect("max page")
                .limit,
            50
        );
        // q: capped length, but blank stays "no filter".
        let long = "q".repeat(TEMPLATE_PRINCIPALS_MAX_SEARCH_LEN + 1);
        let error = parse_principals_query(query(None, Some(&long), None, None))
            .expect_err("bounded search");
        assert_eq!(error.code(), "VALIDATION_FAILED");
        assert_eq!(
            parse_principals_query(query(None, Some("   "), None, None))
                .expect("blank")
                .pattern,
            None
        );
        assert_eq!(
            parse_principals_query(query(None, Some(" a%b "), None, None))
                .expect("search")
                .pattern,
            Some("%a\\%b%".to_owned())
        );
        // kind: closed vocabulary; after: opaque id.
        let error = parse_principals_query(query(Some("everyone"), None, None, None))
            .expect_err("closed kind vocabulary");
        assert_eq!(error.code(), "VALIDATION_FAILED");
        let error = parse_principals_query(query(None, None, None, Some("later")))
            .expect_err("cursor token");
        assert_eq!(error.code(), "VALIDATION_FAILED");
        let cursor = Uuid::now_v7();
        assert_eq!(
            parse_principals_query(query(None, None, None, Some(&cursor.to_string())))
                .expect("cursor")
                .after,
            Some(cursor)
        );
    }
}
