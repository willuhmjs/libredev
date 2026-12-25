//! Apps HTTP handlers (spec 02 route map, spec 09 flows).
//!
//! RBAC runs through the compiled authorization engine
//! ([`crate::authorization::resolve::Authz::check_user`], the same funnel
//! the terminal dial authorizer uses) on `Resource = workspace` with the
//! agent's workspace id/owner/org; a dedicated `workspace_app` resource
//! type is recorded as a HANDOFF. App *sharing* levels are additive to
//! RBAC: `owner`-level apps additionally accept callers holding `connect`
//! on the workspace (administrators), while `public` apps skip RBAC
//! entirely, matching spec 09's visibility model.
//!
//! The app-token ring is installed on `AppState` by boot. API minting,
//! JWKS publication, and proxy verification therefore share the same
//! root-derived ring and rotation state within each replica.

use axum::Json;
use axum::extract::Request;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::Value;
use uuid::Uuid;

use libredev_types::apps::{App, AppHostToken, AppOpenIn, AppSharingLevel};

use crate::authn::AuthContext;
use crate::authn::store::Role;
use crate::authorization::model::{Action, Resource, resources};
use crate::authorization::resolve::Authz;
use crate::{ApiError, ApiResult, AppState};

use super::proxy::app_url_port;
use super::store::{self, AppPatch, PortShareView, Registration};
use super::subdomain::{AppTarget, parse_app_host};
use super::tokens;

/// The app JWT issuer: the canonical `access_url` without its trailing
/// slash, or a fixed fallback when the deployment has none (verification
/// pins whatever the mint used, so the fallback stays self-consistent).
pub(crate) fn issuer(state: &AppState) -> String {
    state.config.access_url.as_ref().map_or_else(
        || "libredev:apps".to_owned(),
        |url| url.as_str().trim_end_matches('/').to_owned(),
    )
}

fn not_found() -> ApiError {
    ApiError::from(libredev_common::Error::not_found())
}

fn forbidden() -> ApiError {
    ApiError::from(libredev_common::Error::forbidden(
        "You do not have permission to perform this action.",
    ))
}

fn validation(message: &str, field: &str) -> ApiError {
    ApiError::from(
        libredev_common::Error::validation(message).with_validation(field, "invalid value"),
    )
}

/// 201 Created with a JSON body (spec 02 for app registration and port
/// share creation).
fn created<T: serde::Serialize>(value: T) -> Response {
    (StatusCode::CREATED, Json(value)).into_response()
}

fn internal(message: impl Into<String>) -> ApiError {
    ApiError::from(libredev_common::Error::internal(message))
}

/// The authorization funnel for workspace-scoped app operations: token
/// scope check first (cookie and `libredev:all` tokens pass), then the
/// engine decision on the workspace resource. The request credential's
/// resource allow-list is attached to the actor so the engine intersects
/// the role decision with it (spec 03: roles ∩ scope) — an allow-listed
/// token reaches nothing outside its list, owner floors included.
async fn authorize(
    state: &AppState,
    auth: &AuthContext,
    scope: &str,
    action: Action,
    workspace_id: Uuid,
    owner_id: Uuid,
    organization_id: Uuid,
) -> ApiResult<()> {
    auth.require_scope(scope)?;
    let resource = Resource::new(resources::WORKSPACE)
        .with_id(workspace_id)
        .with_owner(owner_id)
        .in_org(organization_id);
    let deployment_owner = auth.user.role == Role::Owner;
    let mut resolved = Authz::from_state(state)
        .resolve_user(auth.user.id, deployment_owner)
        .await
        .map_err(|error| internal(error.to_string()))?;
    resolved.actor.scope = auth.authorization_scope();
    let decision =
        crate::authorization::evaluate(&resolved.actor, &resolved.grants, action, &resource);
    if decision.is_allow() {
        Ok(())
    } else {
        Err(forbidden())
    }
}

/// `GET /api/v1/agents/{agent_id}/apps`: the agent's apps as visible to
/// the caller, each carrying its latest live status row.
pub(crate) async fn list_apps(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(agent_id): Path<Uuid>,
) -> ApiResult<Json<Value>> {
    let db = store::pool(&state)?;
    let facts = store::agent_facts(&db, agent_id)
        .await?
        .ok_or_else(not_found)?;
    authorize(
        &state,
        &auth,
        "read",
        Action::Read,
        facts.workspace_id,
        facts.owner_id,
        facts.organization_id,
    )
    .await?;
    let rows = store::list_visible_apps(&db, agent_id, auth.user.id).await?;
    let statuses = store::latest_statuses(&db, agent_id).await?;
    let apps: Vec<serde_json::Value> = rows
        .iter()
        .map(|row| {
            let mut app: App = row.to_app();
            app.statuses = statuses
                .iter()
                .filter(|status| status.app_id == row.id)
                .cloned()
                .collect();
            serde_json::to_value(app).unwrap_or(Value::Null)
        })
        .collect();
    Ok(Json(serde_json::json!({ "apps": apps })))
}

/// Agent-declared app registration body (the fields an agent's heartbeat
/// declares; sharing is not among them).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RegisterBody {
    /// App slug: `[a-z0-9]([a-z0-9-]*[a-z0-9])?`, at most 12 characters.
    /// The cap keeps `{slug}--{workspace}--{owner}` host labels inside the
    /// 63-character DNS label limit for the spec's name sizes.
    pub slug: String,
    #[serde(default)]
    pub display_name: Option<String>,
    #[serde(default)]
    pub icon: Option<String>,
    #[serde(default)]
    pub command: Option<String>,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub external: bool,
    #[serde(default)]
    pub subdomain: bool,
    #[serde(default)]
    pub healthcheck: Option<HealthcheckBody>,
    #[serde(default)]
    pub headers: Option<Value>,
    #[serde(default)]
    pub tooltip: Option<String>,
    #[serde(default)]
    pub hidden: bool,
    #[serde(default)]
    pub open_in: Option<AppOpenIn>,
}

/// Healthcheck declaration (mirrors [`libredev_types::apps::AppHealthcheck`]).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct HealthcheckBody {
    pub url: String,
    #[serde(default)]
    pub interval_ms: Option<i64>,
    #[serde(default)]
    pub threshold: Option<i32>,
}

fn valid_slug(slug: &str) -> bool {
    let bytes = slug.as_bytes();

    !bytes.is_empty()
        && bytes.len() <= 12
        && bytes
            .first()
            .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && bytes
            .last()
            .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
}

fn valid_open_in(open_in: Option<AppOpenIn>) -> Result<Option<AppOpenIn>, ApiError> {
    match open_in {
        // `unknown` is the decode fallback for values newer than this
        // build; it may never be written.
        Some(AppOpenIn::Unknown) => Err(validation(
            "open_in must be one of tab, window, or slim_window.",
            "open_in",
        )),
        other => Ok(other),
    }
}

/// The stored spelling for a writable `open_in` value.
fn open_in_name(open_in: AppOpenIn) -> &'static str {
    match open_in {
        AppOpenIn::Tab => "tab",
        AppOpenIn::Window => "window",
        // `unknown` is refused by [`valid_open_in`] before this point.
        _ => "slim_window",
    }
}

fn valid_sharing(level: AppSharingLevel) -> Result<AppSharingLevel, ApiError> {
    match level {
        AppSharingLevel::Unknown => Err(validation(
            "share_level must be one of owner, authenticated, organization, or public.",
            "share_level",
        )),
        other => Ok(other),
    }
}

/// Port shares delegate access the owner already controls, so `owner` is
/// not a delegable level (coder rejects it at the same boundary): a caller
/// who reaches the endpoint must pick a wider audience or none.
fn valid_port_share_level(level: AppSharingLevel) -> Result<AppSharingLevel, ApiError> {
    match valid_sharing(level)? {
        AppSharingLevel::Owner => Err(validation(
            "share_level must be one of authenticated, organization, or public.",
            "share_level",
        )),
        other => Ok(other),
    }
}

/// `POST /api/v1/agents/{agent_id}/apps`: register (or re-declare) one of
/// the agent's apps. The agent's workspace must be updatable by the caller
/// (the agent's own registration path is the agents lane; this endpoint
/// serves owners and administrators, see HANDOFFS).
pub(crate) async fn create_app(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(agent_id): Path<Uuid>,
    Json(body): Json<RegisterBody>,
) -> ApiResult<Response> {
    if !valid_slug(&body.slug) {
        return Err(validation(
            "slug must be lowercase kebab-case, at most 12 characters.",
            "slug",
        ));
    }
    let open_in = valid_open_in(body.open_in)?;
    let db = store::pool(&state)?;
    let facts = store::agent_facts(&db, agent_id)
        .await?
        .ok_or_else(not_found)?;
    authorize(
        &state,
        &auth,
        "update",
        Action::Update,
        facts.workspace_id,
        facts.owner_id,
        facts.organization_id,
    )
    .await?;
    let healthcheck_url = body
        .healthcheck
        .as_ref()
        .map(|hc| hc.url.clone())
        .filter(|url| !url.is_empty());
    let registration = Registration {
        slug: &body.slug,
        display_name: body.display_name.as_deref().unwrap_or(&body.slug),
        icon: body.icon.as_deref().unwrap_or(""),
        command: body.command.as_deref(),
        url: body.url.as_deref(),
        external: body.external,
        subdomain: body.subdomain,
        healthcheck_url: healthcheck_url.as_deref(),
        healthcheck_interval_ms: body
            .healthcheck
            .as_ref()
            .and_then(|hc| hc.interval_ms)
            .unwrap_or(60_000),
        healthcheck_threshold: body
            .healthcheck
            .as_ref()
            .and_then(|hc| hc.threshold)
            .filter(|t| *t >= 1)
            .unwrap_or(1),
        headers: body.headers.unwrap_or_else(|| serde_json::json!({})),
        tooltip: body.tooltip.as_deref().unwrap_or(""),
        hidden: body.hidden,
        open_in: open_in.map_or("slim_window", open_in_name),
    };
    let row = store::upsert_app(&db, agent_id, &registration)
        .await?
        .ok_or_else(not_found)?;
    Ok(created(row.to_app()))
}

/// `GET /api/v1/agents/{agent_id}/apps/{slug}`: full row for callers with
/// workspace read access (the dashboard's management view).
pub(crate) async fn get_app(
    State(state): State<AppState>,
    auth: AuthContext,
    Path((agent_id, slug)): Path<(Uuid, String)>,
) -> ApiResult<Json<Value>> {
    let db = store::pool(&state)?;
    let facts = store::agent_facts(&db, agent_id)
        .await?
        .ok_or_else(not_found)?;
    authorize(
        &state,
        &auth,
        "read",
        Action::Read,
        facts.workspace_id,
        facts.owner_id,
        facts.organization_id,
    )
    .await?;
    let row = store::get_app(&db, agent_id, &slug)
        .await?
        .ok_or_else(not_found)?;
    let statuses = store::latest_statuses(&db, agent_id).await?;
    let mut app: App = row.to_app();
    app.statuses = statuses
        .iter()
        .filter(|status| status.app_id == row.id)
        .cloned()
        .collect();
    Ok(Json(serde_json::to_value(app).unwrap_or(Value::Null)))
}

/// User-managed fields (spec 09 "Sharing, healthchecks, and enablement").
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct UpdateBody {
    #[serde(default)]
    pub display_name: Option<String>,
    #[serde(default)]
    pub icon: Option<String>,
    #[serde(default)]
    pub share_level: Option<AppSharingLevel>,
    #[serde(default)]
    pub healthcheck: Option<HealthcheckBody>,
    #[serde(default)]
    pub open_in: Option<AppOpenIn>,
    #[serde(default)]
    pub hidden: Option<bool>,
    #[serde(default)]
    pub tooltip: Option<String>,
    /// Nested option: absent keeps the stored group, `null` clears it, a
    /// string sets it.
    #[serde(default)]
    #[allow(clippy::option_option)] // PATCH semantics: None unchanged, Some(None) clears
    pub group: Option<Option<String>>,
    #[serde(default)]
    pub enabled: Option<bool>,
}

/// `PATCH /api/v1/agents/{agent_id}/apps/{slug}`: sharing level,
/// healthcheck, display fields, and the enabled toggle.
pub(crate) async fn update_app(
    State(state): State<AppState>,
    auth: AuthContext,
    Path((agent_id, slug)): Path<(Uuid, String)>,
    Json(body): Json<UpdateBody>,
) -> ApiResult<Json<Value>> {
    let sharing = body.share_level.map(valid_sharing).transpose()?;
    let open_in = valid_open_in(body.open_in)?;
    let db = store::pool(&state)?;
    let facts = store::agent_facts(&db, agent_id)
        .await?
        .ok_or_else(not_found)?;
    authorize(
        &state,
        &auth,
        "update",
        Action::Update,
        facts.workspace_id,
        facts.owner_id,
        facts.organization_id,
    )
    .await?;
    if store::get_app(&db, agent_id, &slug).await?.is_none() {
        return Err(not_found());
    }
    if let Some(level) = sharing
        && !facts.cap_allows(level)
    {
        return Err(validation(
            &format!(
                "share_level {level} exceeds the template maximum port sharing level {}.",
                facts.max_port_share_level
            ),
            "share_level",
        ));
    }
    let patch = AppPatch {
        display_name: body.display_name,
        icon: body.icon,
        command: None,
        url: None,
        external: None,
        subdomain: None,
        sharing_level: sharing,
        healthcheck_url: body.healthcheck.as_ref().map(|hc| hc.url.clone()),
        healthcheck_interval_ms: body.healthcheck.as_ref().and_then(|hc| hc.interval_ms),
        healthcheck_threshold: body.healthcheck.as_ref().and_then(|hc| hc.threshold),
        tooltip: body.tooltip,
        hidden: body.hidden,
        open_in,
        display_group: body.group,
        enabled: body.enabled,
    };
    let row = store::patch_app(&db, agent_id, &slug, &patch)
        .await?
        .ok_or_else(not_found)?;
    Ok(Json(
        serde_json::to_value(row.to_app()).unwrap_or(Value::Null),
    ))
}

/// `DELETE /api/v1/agents/{agent_id}/apps/{slug}`: unregister the app.
pub(crate) async fn delete_app(
    State(state): State<AppState>,
    auth: AuthContext,
    Path((agent_id, slug)): Path<(Uuid, String)>,
) -> ApiResult<StatusCode> {
    let db = store::pool(&state)?;
    let facts = store::agent_facts(&db, agent_id)
        .await?
        .ok_or_else(not_found)?;
    authorize(
        &state,
        &auth,
        "update",
        Action::Update,
        facts.workspace_id,
        facts.owner_id,
        facts.organization_id,
    )
    .await?;
    if !store::delete_app(&db, agent_id, &slug).await? {
        return Err(not_found());
    }
    Ok(StatusCode::NO_CONTENT)
}

/// Port-share upsert body.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PortShareBody {
    pub agent_name: String,
    pub port: i32,
    pub share_level: AppSharingLevel,
    #[serde(default)]
    pub protocol: Option<String>,
}

/// `GET /api/v1/workspaces/{workspace_id}/port-shares`.
pub(crate) async fn list_port_shares(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(workspace_id): Path<Uuid>,
) -> ApiResult<Json<Vec<PortShareView>>> {
    let db = store::pool(&state)?;
    let facts = store::workspace_facts(&db, workspace_id)
        .await?
        .ok_or_else(not_found)?;
    authorize(
        &state,
        &auth,
        "read",
        Action::Read,
        facts.id,
        facts.owner_id,
        facts.organization_id,
    )
    .await?;
    Ok(Json(store::list_port_shares(&db, workspace_id).await?))
}

/// `POST /api/v1/workspaces/{workspace_id}/port-shares`: insert-or-replace
/// one share (the workspace owner delegates port access; spec 09 "Port
/// sharing").
pub(crate) async fn upsert_port_share(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(workspace_id): Path<Uuid>,
    Json(body): Json<PortShareBody>,
) -> ApiResult<Response> {
    let level = valid_port_share_level(body.share_level)?;
    // Reserved service ports (0-8) are not shareable; coder admits the
    // agent minimum listening port (9) and up for port shares.
    if !(9..=65_535).contains(&body.port) {
        return Err(validation("port must be between 9 and 65535.", "port"));
    }
    let protocol = body.protocol.as_deref().unwrap_or("http");
    if protocol != "http" && protocol != "https" {
        return Err(validation("protocol must be http or https.", "protocol"));
    }
    let db = store::pool(&state)?;
    let facts = store::workspace_facts(&db, workspace_id)
        .await?
        .ok_or_else(not_found)?;
    authorize(
        &state,
        &auth,
        "update",
        Action::Update,
        facts.id,
        facts.owner_id,
        facts.organization_id,
    )
    .await?;
    if !facts.cap_allows(level) {
        return Err(validation(
            &format!(
                "share_level {level} exceeds the template maximum port sharing level {}.",
                facts.max_port_share_level
            ),
            "share_level",
        ));
    }
    if !store::agent_in_workspace(&db, workspace_id, &body.agent_name).await? {
        return Err(validation(
            "agent_name does not belong to this workspace.",
            "agent_name",
        ));
    }
    Ok(created(
        store::upsert_port_share(
            &db,
            workspace_id,
            &body.agent_name,
            body.port,
            level,
            protocol,
        )
        .await?,
    ))
}

/// `DELETE /api/v1/workspaces/{workspace_id}/port-shares/{agent_name}/{port}`.
pub(crate) async fn delete_port_share(
    State(state): State<AppState>,
    auth: AuthContext,
    Path((workspace_id, agent_name, port)): Path<(Uuid, String, i32)>,
) -> ApiResult<Json<PortShareView>> {
    let db = store::pool(&state)?;
    let facts = store::workspace_facts(&db, workspace_id)
        .await?
        .ok_or_else(not_found)?;
    authorize(
        &state,
        &auth,
        "update",
        Action::Update,
        facts.id,
        facts.owner_id,
        facts.organization_id,
    )
    .await?;
    store::delete_port_share(&db, workspace_id, &agent_name, port)
        .await?
        .ok_or_else(not_found)
        .map(Json)
}

/// `POST /api/v1/apps/host-token` request: the wildcard host being
/// opened, as the browser (or proxy redirect) saw it.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct HostTokenBody {
    pub host: String,
    /// A previously minted single-use sign-in token (the redirecting flow
    /// presents it here); a session-authenticated call may omit it.
    #[serde(default)]
    pub signin_token: Option<String>,
}

/// `POST /api/v1/apps/host-token`: mint the proxy-facing grant for one
/// wildcard host. The caller authenticates through the API's own mechanism
/// (session cookie or bearer token) and the sharing gates of the target
/// are re-evaluated server-side before anything is signed (spec 09
/// "App tokens"; the grant is also bound to the exact host so it can never
/// unlock a different app).
pub(crate) async fn host_token(
    State(state): State<AppState>,
    auth: AuthContext,
    Json(body): Json<HostTokenBody>,
) -> ApiResult<Json<AppHostToken>> {
    // A proxy grant unlocks mesh dials, so this is a connection-plane
    // mint: the token must carry `connection:use` (session tokens hold
    // `libredev:all`), and its resource allow-list caps the connect
    // decision below through the shared `authorize` funnel.
    auth.require_scope("connection:use")?;
    let db = store::pool(&state)?;
    let parsed = parse_app_host(&body.host)
        .ok_or_else(|| validation("host is not a well-formed wildcard app host.", "host"))?;
    let host = body.host.to_ascii_lowercase();
    // A sign-in token presented with the request must belong to this user
    // and be fresh and single-use; it never widens access.
    if let Some(token) = &body.signin_token {
        tokens::verify_app_signin_shared(
            token,
            &state.app_tokens.jwks(),
            Some(&issuer(&state)),
            Some(auth.user.id),
            Some(&host),
            &db,
            chrono::Utc::now(),
        )
        .await
        .map_err(|error| match error {
            tokens::AppTokenError::LedgerUnavailable => {
                ApiError::from(libredev_common::Error::unavailable(
                    "The app sign-in replay ledger is unavailable.",
                ))
            }
            _ => forbidden(),
        })?;
    }
    let (workspace_id, owner_id, organization_id, sharing_level) = match &parsed.target {
        AppTarget::SubdomainApp { slug } => {
            let resolved = store::resolve_by_slug(
                &db,
                &parsed.owner,
                &parsed.workspace,
                None,
                slug,
                Some(auth.user.id),
            )
            .await?
            .ok_or_else(not_found)?;
            // `owner`-level apps are invisible (404) to callers the share
            // list excludes; team/org/public apps stay visible so the
            // connect/share checks below can answer 403 honestly.
            if resolved.app.sharing_level == "owner" && !resolved.can_read {
                return Err(not_found());
            }
            if !resolved.app.cap_allows() {
                return Err(forbidden());
            }
            if app_url_port(&resolved.app.url).is_none() {
                return Err(internal("the resolved app exposes no dialable URL"));
            }
            (
                resolved.app.workspace_id,
                resolved.app.owner_id,
                resolved.app.organization_id,
                resolved.app.sharing_level.clone(),
            )
        }
        AppTarget::Port { port, agent_name } => {
            let share = store::resolve_port_share(
                &db,
                &parsed.owner,
                &parsed.workspace,
                agent_name,
                i32::from(*port),
            )
            .await?
            .ok_or_else(not_found)?;
            if !share.cap_allows() {
                return Err(forbidden());
            }
            // `owner`-level port shares behave like owner-level apps (the
            // engine's owner fast-path plus `connect` grants); the wider
            // levels stay visible so the connect gate below can answer 403
            // honestly: a share row alone never authorizes a mesh dial
            // (deliberate sharing restriction, spec 37 scoped grants).
            (
                share.workspace_id,
                share.owner_id,
                share.organization_id,
                share.share_level.clone(),
            )
        }
    };
    if sharing_level == "organization"
        && owner_id != auth.user.id
        && !store::is_org_member(&db, organization_id, auth.user.id).await?
    {
        return Err(forbidden());
    }
    // Uniform dial gate (deliberate sharing restriction, mirroring
    // `serve::authorize_open`): every mesh dial presents a scoped grant
    // minted only after workspace `connect` (spec 37), so a proxy grant is
    // minted exactly for viewers who could actually dial. Minting a cookie
    // for a share-only viewer without `connect` would be dishonest.
    authorize(
        &state,
        &auth,
        "connection:use",
        Action::Connect,
        workspace_id,
        owner_id,
        organization_id,
    )
    .await?;
    let grant = state
        .app_tokens
        .mint_grant(
            &issuer(&state),
            auth.user.id,
            &host,
            chrono::Utc::now(),
            tokens::APP_TOKEN_TTL,
        )
        .map_err(|error| internal(format!("app grant could not be signed: {error}")))?;
    Ok(Json(AppHostToken { host_token: grant }))
}

/// `auth-redirect` query: the app identity being entered and the
/// same-origin redirect target to bounce back to.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AuthRedirectQuery {
    /// The wildcard app host (or `host/@owner/workspace.apps/slug` path
    /// identity, only with path apps enabled) the viewer is entering.
    pub host: String,
    /// Same-origin URL to redirect back to with the sign-in token.
    pub redirect_uri: String,
    /// Delivery mode: `fragment` (default; the browser-side shell trades
    /// the token for the cookie) or `query` (the wildcard proxy consumes
    /// `?libredev_token=` itself and answers with the cookie + a clean
    /// redirect, which needs no page script and works for API-key
    /// clients; coder smuggles the credential in the redirect URL's
    /// userinfo for the same purpose).
    #[serde(default)]
    pub mode: Option<String>,
}

/// Resolve an app host (wildcard subdomain, wildcard port share, or
/// dashboard path form) to its workspace facts for the ceiling-gated
/// handoff check in [`auth_redirect`]. Unknown targets hide as 404, the
/// same shape the proxy shows for unresolvable hosts.
async fn resolve_handoff_target(
    state: &AppState,
    db: &sqlx::PgPool,
    viewer: Uuid,
    host: &str,
) -> ApiResult<(Uuid, Uuid, Uuid)> {
    if let Some((_, path)) = host.split_once("/@") {
        if !state.options.path_apps_enable {
            return Err(validation(
                "host is not a well-formed wildcard app host.",
                "host",
            ));
        }
        let path = format!("/@{path}");
        let (route, _) = crate::apps::listener::classify_path(&path)
            .ok_or_else(|| validation("host is not a well-formed path app identity.", "host"))?
            .map_err(|reason| validation(&reason, "host"))?;
        let crate::apps::listener::AppRoute::Path {
            owner,
            workspace,
            agent,
            slug,
        } = route
        else {
            return Err(validation(
                "host is not a well-formed path app identity.",
                "host",
            ));
        };
        let resolved = store::resolve_by_slug(
            db,
            &owner,
            &workspace,
            agent.as_deref(),
            &slug,
            Some(viewer),
        )
        .await?
        .ok_or_else(not_found)?;
        return Ok((
            resolved.app.workspace_id,
            resolved.app.owner_id,
            resolved.app.organization_id,
        ));
    }
    let parsed = parse_app_host(host)
        .ok_or_else(|| validation("host is not a well-formed wildcard app host.", "host"))?;
    match &parsed.target {
        AppTarget::SubdomainApp { slug } => {
            let resolved = store::resolve_by_slug(
                db,
                &parsed.owner,
                &parsed.workspace,
                None,
                slug,
                Some(viewer),
            )
            .await?
            .ok_or_else(not_found)?;
            Ok((
                resolved.app.workspace_id,
                resolved.app.owner_id,
                resolved.app.organization_id,
            ))
        }
        AppTarget::Port { port, agent_name } => {
            let share = store::resolve_port_share(
                db,
                &parsed.owner,
                &parsed.workspace,
                agent_name,
                i32::from(*port),
            )
            .await?
            .ok_or_else(not_found)?;
            Ok((share.workspace_id, share.owner_id, share.organization_id))
        }
    }
}

/// `GET|POST /api/v1/apps/auth-redirect`: hand the authenticated viewer a
/// single-use sign-in token for `host` and bounce them to `redirect_uri`
/// (spec 09 "Reaching apps": the token travels in the URL *fragment*,
/// which never reaches server logs or `Referer`, or in the `libredev_token`
/// query parameter for the proxy-side exchange).
///
/// The redirect target is pinned to the deployment's wildcard zone (or,
/// for path identities, to the exact identity host); both the target host
/// and the token's `request_id` bind to the requested app identity, so a
/// minted token cannot be replayed against another app.
pub(crate) async fn auth_redirect(
    State(state): State<AppState>,
    auth: AuthContext,
    Query(query): Query<AuthRedirectQuery>,
) -> ApiResult<Response> {
    // The sign-in token hands the viewer into an app's mesh-dial flow, so
    // this is a connection-plane mint: every bearer must carry
    // `connection:use` (session tokens hold `libredev:all` and pass).
    auth.require_scope("connection:use")?;
    let mode = query.mode.as_deref().unwrap_or("fragment");
    if mode != "fragment" && mode != "query" {
        return Err(validation("mode must be fragment or query.", "mode"));
    }
    // A credential carrying a resource allow-list (a scoped PAT) must not
    // open a handoff into an app on a workspace outside its list: the
    // stateless sign-in/grant cookies do not carry the bearer's ceiling,
    // so mint time is the only place that ceiling can be enforced.
    // Ceiling-free credentials (session cookies, `libredev:all` tokens)
    // keep the established sharing contract — hop visibility follows the
    // share level and the honest 403 for a missing `connect` comes from
    // the dial re-check in `serve::authorize_open`.
    if auth.authorization_scope().is_some() {
        let db = store::pool(&state)?;
        let (workspace_id, owner_id, organization_id) =
            resolve_handoff_target(&state, &db, auth.user.id, &query.host).await?;
        // Uniform dial gate (mirrors `host_token` and the dial-side
        // `serve::authorize_open`), with the allow-list ceiling attached
        // to the actor by the shared funnel.
        authorize(
            &state,
            &auth,
            "connection:use",
            Action::Connect,
            workspace_id,
            owner_id,
            organization_id,
        )
        .await?;
    }
    // Validate the app identity: a wildcard host label grammar match, or
    // (path apps enabled) a dashboard-hosted path identity. `request_id`
    // is rebuilt canonically so it always equals the identity string the
    // proxy verifies against (`AppRoute::identity`).
    let is_path_identity = query.host.contains("/@");
    let (identity_host, request_id) = if let Some((host, path)) = query.host.split_once("/@") {
        if !state.options.path_apps_enable {
            return Err(validation(
                "host is not a well-formed wildcard app host.",
                "host",
            ));
        }
        let path = format!("/@{path}");
        let (route, _) = crate::apps::listener::classify_path(&path)
            .ok_or_else(|| validation("host is not a well-formed path app identity.", "host"))?
            .map_err(|reason| validation(&reason, "host"))?;
        let crate::apps::listener::AppRoute::Path {
            owner,
            workspace,
            agent,
            slug,
        } = route
        else {
            return Err(validation(
                "host is not a well-formed path app identity.",
                "host",
            ));
        };
        let host = host.to_ascii_lowercase();
        let canonical =
            crate::apps::listener::canonical_path_for(&owner, &workspace, agent.as_deref(), &slug);
        (host.clone(), format!("{host}{canonical}"))
    } else {
        parse_app_host(&query.host)
            .ok_or_else(|| validation("host is not a well-formed wildcard app host.", "host"))?;
        (
            query.host.to_ascii_lowercase(),
            query.host.to_ascii_lowercase(),
        )
    };
    let wildcard = state
        .config
        .wildcard_domain
        .as_deref()
        .ok_or_else(|| internal("auth-redirect requires a configured wildcard domain"))?;
    let zone = wildcard.strip_prefix("*.").unwrap_or(wildcard);
    let target_host = redirect_host(&query.redirect_uri).ok_or_else(|| {
        validation(
            "redirect_uri must be an absolute http(s) URL.",
            "redirect_uri",
        )
    })?;
    let target_ok = if is_path_identity {
        // Path identities live on the dashboard origin: the bounce-back
        // must return to the exact host the identity names, and the
        // identity must actually name this deployment's access host.
        let access_host = state
            .config
            .access_url
            .as_ref()
            .map(|url| url.host_str().unwrap_or_default().to_ascii_lowercase());
        access_host.as_deref() == Some(identity_host.as_str()) && target_host == identity_host
    } else {
        in_zone(&target_host, zone)
    };
    if !target_ok {
        return Err(validation(
            "redirect_uri must be inside the deployment's wildcard zone.",
            "redirect_uri",
        ));
    }
    let token = state
        .app_tokens
        .mint_signin(
            &issuer(&state),
            auth.user.id,
            &request_id,
            chrono::Utc::now(),
            tokens::APP_TOKEN_TTL,
        )
        .map_err(|error| internal(format!("sign-in token could not be signed: {error}")))?;
    // Replace any existing fragment; the viewer's page-level fragment is
    // not preserved across the handoff.
    let base = query
        .redirect_uri
        .split_once('#')
        .map_or(query.redirect_uri.as_str(), |(base, _)| base);
    let location = if mode == "query" {
        let separator = if base.contains('?') { '&' } else { '?' };
        format!(
            "{base}{separator}{}={token}",
            super::listener::APP_SIGNIN_PARAM
        )
    } else {
        format!("{base}#libredev_app_token={token}")
    };
    let response = axum::http::Response::builder()
        .status(StatusCode::SEE_OTHER)
        .header(header::LOCATION, location)
        .body(axum::body::Body::empty())
        .map_err(|_| validation("the redirect target is not a valid URL.", "redirect_uri"))?;
    Ok(response.into_response())
}

/// `GET /api/v1/apps/jwks.json`: the app-token public key set (mounted at
/// the router root, spec 09: enforced at `*.{wildcard_domain}`, not under
/// `/api/v1`).
pub(crate) async fn app_jwks(State(state): State<AppState>) -> Json<tokens::AppJwks> {
    Json(state.app_tokens.jwks())
}

/// Agent-reported app status (spec 16 `AppStatus`; mirrors coder's
/// `report_app_health` companion for the `statuses` channel).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AppStatusBody {
    pub app_id: String,
    pub state: String,
    #[serde(default)]
    pub message: String,
    #[serde(default)]
    pub uri: Option<String>,
}

/// `POST /api/v1/agent/app-status`: record one app status transition for
/// an app of the reporting agent. The newest row per app surfaces in
/// `App.statuses`; the previous row also identifies working→idle/complete/
/// failure transitions that feed best-effort workspace activity.
pub(crate) async fn report_app_status(
    State(state): State<AppState>,
    agent: crate::agents::AuthenticatedAgent,
    Json(body): Json<AppStatusBody>,
) -> ApiResult<StatusCode> {
    let state_name = match body.state.as_str() {
        "working" | "idle" | "complete" | "failure" => body.state.as_str(),
        other => {
            return Err(validation(
                &format!("state {other:?} is not one of working, idle, complete, failure."),
                "state",
            ));
        }
    };
    let app_id = Uuid::parse_str(&body.app_id)
        .map_err(|_| validation("app_id must be a UUID.", "app_id"))?;
    let db = store::pool(&state)?;
    let facts = store::agent_facts(&db, agent.agent_id())
        .await?
        .ok_or_else(not_found)?;
    if !store::app_owned_by_agent(&db, agent.agent_id(), app_id).await? {
        return Err(not_found());
    }
    // Message and URI validation are independent: a bad URI must not reject
    // the state transition or its sanitized message.
    let (state_name, message, uri) =
        store::sanitize_app_status_transition(state_name, &body.message, body.uri.as_deref());
    let previous_state =
        store::previous_app_status_state(&db, agent.agent_id(), app_id).await?;
    store::insert_app_status(
        &db,
        facts.workspace_id,
        agent.agent_id(),
        app_id,
        state_name,
        &message,
        uri.as_deref(),
    )
    .await?;

    // Coder's behavioral reference treats both entering and leaving working
    // as activity. Reuse the stable `workspace_app` attribution rather than
    // adding a client-driven usage-ping route. The status insert is already
    // committed: bump_best_effort logs any activity error (including an
    // unexpected storage/wake failure), rolls back only its own transaction,
    // and leaves this valid transition and its 204 response intact.
    if state_name == "working" || previous_state.as_deref() == Some("working") {
        crate::workspaces::usage::bump_best_effort(
            Some(&db),
            crate::workspaces::usage::ActivityFacts {
                workspace_id: facts.workspace_id,
                agent_id: Some(agent.agent_id()),
                user_id: Some(facts.owner_id),
            },
            crate::workspaces::usage::ActivitySource::AppSession,
        )
        .await;
    }
    Ok(StatusCode::NO_CONTENT)
}

/// The host portion of an absolute http(s) URL (no userinfo, no port, no
/// IPv6 brackets); `None` for anything else.
fn redirect_host(uri: &str) -> Option<String> {
    let rest = uri
        .strip_prefix("http://")
        .or_else(|| uri.strip_prefix("https://"))?;
    let authority = rest.find(['/', '?', '#']).map_or(rest, |end| &rest[..end]);
    let hostport = authority.rsplit_once('@').map_or(authority, |(_, hp)| hp);
    let host = if hostport.starts_with('[') {
        hostport.split_once(']')?.0.trim_start_matches('[')
    } else {
        hostport.rsplit_once(':').map_or(hostport, |(h, _)| h)
    };
    (!host.is_empty()).then(|| host.to_ascii_lowercase())
}

/// True when `host` equals or is a subdomain of the wildcard `zone` (the
/// zone as configured with its `*.` stripped).
fn in_zone(host: &str, zone: &str) -> bool {
    host == zone || host.ends_with(&format!(".{zone}"))
}

/// `Cache-Control: no-store`: the JWKS reflects the current ephemeral key
/// and must never be served stale by the proxy (same discipline as the
/// dial JWKS and the OIDC endpoints).
pub(crate) async fn no_store(request: Request, next: Next) -> Response {
    let mut response = next.run(request).await;
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}
