//! HTTP surface for the `OAuth2` provider.
//!
//! Three trees with deliberately different error contracts:
//!
//! - [`oauth2_api_router`] merges into `/api/v1` and uses the generic
//!   platform envelope (it is a management API, not an `OAuth2` protocol
//!   endpoint). Client CRUD lives here.
//! - [`oauth2_provider_router`] mounts at `/oauth2` and answers
//!   exclusively in RFC 6749 shapes (see [`super::error`]) with
//!   `Cache-Control: no-store` on every response, success included.
//!   Paths are the spec-02 spec-fixed set: `/authorize`, `/token`,
//!   `/revoke`, `/register`; `/consent` is the JSON data source for the
//!   dedicated Svelte browser route, not a second authorization endpoint.
//! - [`oauth2_wellknown_router`] serves the RFC 8414 discovery document
//!   at the spec-fixed root path `/.well-known/oauth-authorization-server`
//!   and nests at the listener root (mount line reported to the router
//!   lane; it supersedes the former `/api/v1/oauth2/providers/config`
//!   stand-in, which is removed rather than kept alongside).
//!
//! The provider routes run behind the same `csrf_guard` layer as
//! `/api/v1/auth/*` (mount instructions in the module docs): browser
//! session calls must present the CSRF double-submit token, and a CSRF
//! rejection therefore surfaces as the guard's envelope, a documented
//! deviation noted in the final report.

use axum::extract::{Form, OriginalUri, Query, Request, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use serde::Deserialize;
use tower_http::add_extension::AddExtensionLayer;
use uuid::Uuid;

use crate::ApiError;
use crate::AppState;
use crate::audit::{AuditAction, AuditEvent, AuditResource, AuditResourceType};
use crate::authn::AuthContext;
use crate::authorization::{Action, Authorizer, Resource, resources};
use crate::middleware::{ClientIp, RateLimiter};

use super::error::{OAuth2Error, json_headers};
use super::service::{OAuth2Provider, TokenResponse};

/// Management-plane routes, merged into the authenticated `/api/v1`
/// tree (envelope errors, CSRF-guarded).
pub fn oauth2_api_router() -> Router<AppState> {
    Router::new()
        .route("/oauth2/clients", post(create_client).get(list_clients))
        .route(
            "/oauth2/clients/{client_id}",
            get(get_client).patch(update_client).delete(delete_client),
        )
        .route("/oauth2/clients/{client_id}/secret", post(rotate_secret))
        .route(
            "/oauth2/clients/{client_id}/secrets",
            get(list_client_secrets),
        )
        .route(
            "/oauth2/clients/{client_id}/secrets/{secret_id}",
            delete(retire_client_secret),
        )
}

/// Per-user grant surface, merged into the authenticated `/api/v1` tree
/// next to the client CRUD (envelope errors, CSRF-guarded): the
/// authorized-applications listing and its revocation routes.
///
/// Revocation is subject-scoped on both surfaces — callers always act on
/// their own grants. The provider-tree purge (`DELETE /oauth2/token`) now
/// REQUIRES `client_id` and removes exactly one application's
/// codes/tokens/backing api keys; this router adds the per-app management
/// alias plus the explicit all-apps purge. Every route here runs through
/// the provider's subject-authorization helper
/// ([`super::service::OAuth2Provider::authorize_subject`]) on the
/// owner-scoped `oauth2_app_code_token` resource first: `GET` requires
/// `Read` authority, revocations require `Delete`, so empty, narrowed, or
/// allow-listed restricted credentials never mutate (or read) another
/// posture's grant state.
///
/// Classification: `openapi_inventory` keeps this router `Excluded` until
/// `xtask openapi --write` regenerates the snapshot (this lane may not
/// touch generated files).
pub fn oauth2_grants_router() -> Router<AppState> {
    Router::new()
        .route("/oauth2/grants", get(list_grants).delete(revoke_all_grants))
        .route("/oauth2/grants/{client_id}", delete(revoke_app_grants))
}

/// Data-plane (protocol) routes, nested under `/oauth2`. `auth` is the
/// same `AuthService` the auth tree received; the rate limiter mirrors
/// the login-family limiter (spec 10: token and authorize share it).
///
/// Path set is the spec-02 spec-fixed one: `/authorize`, `/token`
/// (singular; the audit called the former plural a deviation to fix),
/// `/revoke`, `/register`. `DELETE /oauth2/tokens` stays mounted as a
/// scheduled removal (spec 02 drops the duplicate in favor of
/// `/oauth2/revoke`; removing it is a behavior deletion, so it is
/// scheduled, not silently kept): the plural path no longer accepts the
/// token POST, and the same purge verb is also exposed under the
/// spec-fixed singular path. Both DELETE forms REQUIRE a `client_id`
/// query parameter and revoke exactly that application's grants for the
/// calling subject (codes, grant rows, and backing api keys); the silent
/// revoke-everything default was removed in favor of the explicit
/// `DELETE /api/v1/oauth2/grants`.
///
/// Gating: the whole tree hides behind a hidden `404` (settings gate,
/// outermost) while the provider is disabled; rejected requests never
/// reach the rate limiter and answer without cache headers, because a
/// rejection carries no credential.
pub fn oauth2_provider_router(
    state: &AppState,
    auth: crate::authn::AuthService,
) -> Router<AppState> {
    Router::new()
        .route("/authorize", get(authorize_prompt).post(authorize))
        // The browser-facing authorization GET redirects to the Svelte
        // consent route. This JSON endpoint is only its data source; it is
        // not the response a browser receives for /authorize itself.
        .route("/consent", get(consent_details))
        .route("/token", post(tokens).delete(delete_user_tokens))
        .route("/tokens", delete(delete_user_tokens))
        .route("/register", post(register_client))
        .route("/revoke", post(revoke))
        .layer(AddExtensionLayer::new(auth))
        .layer(AddExtensionLayer::new(RateLimiter::per_minute(60)))
        .layer(axum::middleware::from_fn(no_store))
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            super::settings::require_provider_enabled,
        ))
}

/// RFC 8414 authorization-server metadata at the spec-fixed root path
/// `/.well-known/oauth-authorization-server` (spec 02 "`OAuth2` provider"
/// row; public), plus RFC 9728 protected-resource metadata at
/// `/.well-known/oauth-protected-resource` and its path form (audit P2:
/// RFC 9728 names this the discovery URL resource servers must answer;
/// the surface lane still needs to classify the new route — see the
/// handoff note in `reports/oauth2-security-lane.md`). Public GET, so
/// the route-layer CSRF check never fires; `no-store` matches the
/// provider tree (spec 10 "Cookie and header matrix"). Merge into
/// [`crate::router::base_router`] at the listener root. The documents
/// hide behind the same hidden `404` as the provider tree while the
/// provider is disabled, and advertisement of `registration_endpoint`
/// continues to track dynamic registration only.
pub fn oauth2_wellknown_router(
    state: &AppState,
    auth: crate::authn::AuthService,
) -> Router<AppState> {
    Router::new()
        .route(
            "/.well-known/oauth-authorization-server",
            get(authorization_server_metadata),
        )
        .route(
            "/.well-known/oauth-protected-resource",
            get(protected_resource_metadata),
        )
        .route(
            "/.well-known/oauth-protected-resource/{*suffix}",
            get(protected_resource_metadata),
        )
        .layer(AddExtensionLayer::new(auth))
        .layer(axum::middleware::from_fn(no_store))
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            super::settings::require_provider_enabled,
        ))
}

async fn no_store(request: Request, next: Next) -> Response {
    let mut response = next.run(request).await;
    if !response.headers().contains_key(header::CACHE_CONTROL) {
        response.headers_mut().insert(
            header::CACHE_CONTROL,
            axum::http::HeaderValue::from_static(super::error::NOSTORE),
        );
    }
    response
}

// ----------------------------------------------------------------------
// Construction helpers
// ----------------------------------------------------------------------

async fn provider(
    state: &AppState,
    auth: crate::authn::AuthService,
) -> Result<OAuth2Provider, ApiError> {
    let db = state.db.clone().ok_or_else(|| {
        ApiError::from(libredev_common::Error::unavailable(
            "OAuth2 provider requires the database.",
        ))
    })?;
    // Management-plane gating: while the provider is disabled the tree
    // answers the same hidden 404 as the protocol routes (checked in the
    // handler rather than in a router layer so the inventory TRACE probe
    // still observes the mounted methods; see the note in
    // [`super::settings::require_provider_enabled_api`]).
    super::settings::require_provider_enabled_api(state).await?;
    Ok(OAuth2Provider::new(db, auth))
}

fn provider_rfc(
    state: &AppState,
    auth: crate::authn::AuthService,
) -> Result<OAuth2Provider, OAuth2Error> {
    let db = state.db.clone().ok_or_else(|| {
        OAuth2Error::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "temporarily_unavailable",
            "OAuth2 provider requires the database.",
        )
    })?;
    Ok(OAuth2Provider::new(db, auth))
}

fn origin(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(header::ORIGIN)
        .and_then(|value| value.to_str().ok())
}

fn issuer_of(state: &AppState, headers: &HeaderMap) -> String {
    OAuth2Provider::issuer(
        state.config.access_url.as_ref().map(url::Url::as_str),
        origin(headers),
    )
}

fn rate_limit(limiter: &RateLimiter, ip: ClientIp) -> Result<(), OAuth2Error> {
    limiter
        .check(&format!("oauth2:{}", ip.0))
        .map_err(OAuth2Error::temporarily_unavailable)
}

// ----------------------------------------------------------------------
// Management API (envelope tree)
// ----------------------------------------------------------------------

#[derive(Deserialize)]
struct OrgQuery {
    organization_id: Uuid,
}

#[derive(Deserialize)]
struct CreateClientRequest {
    name: String,
    #[serde(default)]
    icon: String,
    /// `confidential` (default) or `public`; public clients have no
    /// secret and must use PKCE.
    #[serde(default = "default_client_type")]
    client_type: String,
    redirect_uris: Vec<String>,
    #[serde(default)]
    scopes: Vec<String>,
}

#[derive(Deserialize)]
struct UpdateClientRequest {
    name: String,
    #[serde(default)]
    icon: String,
    redirect_uris: Vec<String>,
    #[serde(default = "default_grant_types")]
    grant_types: Vec<String>,
    #[serde(default)]
    scopes: Vec<String>,
}

fn default_client_type() -> String {
    "confidential".to_owned()
}

fn default_grant_types() -> Vec<String> {
    super::service::GRANT_TYPES
        .iter()
        .map(|grant| (*grant).to_owned())
        .collect()
}

/// Read gate for organization-scoped client CRUD: the explicit
/// management scope plus either the site-owner bit or organization
/// membership, read from the same tables the audit lane trusts.
/// Non-members answer the hidden `404` so cross-org existence never
/// leaks. Mutations run through [`authorize_org_write`] instead —
/// membership alone never edits the registry.
async fn authorize_org_read(
    provider: &OAuth2Provider,
    auth: &AuthContext,
    organization_id: Uuid,
) -> Result<(), ApiError> {
    auth.require_scope("oauth2_app:manage")?;
    let store = provider.store();
    let site_owner = store
        .is_site_owner(auth.user.id)
        .await
        .map_err(ApiError::from)?;
    if site_owner {
        return Ok(());
    }
    let member = store
        .is_organization_member(auth.user.id, organization_id)
        .await
        .map_err(ApiError::from)?;
    if member {
        return Ok(());
    }
    Err(ApiError::from(libredev_common::Error::not_found()))
}

/// Write gate for client mutations (create/update/delete/secret
/// rotate): the explicit `oauth2_app:manage` scope PLUS an RBAC Allow
/// from the platform engine for the action on the organization's
/// `oauth2_app` resource. Organization administrative grants (e.g.
/// `oauth2_app:*` at org level) fire for members of that org; the
/// deployment owner votes through the site wildcard. A plain member is
/// denied with the canonical `403` — existence in the organization no
/// longer implies registry authority (audit P1).
fn authorize_org_write(
    authz: &Authorizer,
    auth: &AuthContext,
    organization_id: Uuid,
    action: Action,
) -> Result<(), ApiError> {
    auth.require_scope("oauth2_app:manage")?;
    authz.require(
        action,
        &Resource::new(resources::OAUTH2_APP).in_org(organization_id),
    )
}

async fn create_client(
    state: State<AppState>,
    service: crate::authn::AuthService,
    auth: AuthContext,
    authz: Authorizer,
    Query(query): Query<OrgQuery>,
    Json(request): Json<CreateClientRequest>,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    let provider = provider(&state, service).await?;
    authorize_org_write(&authz, &auth, query.organization_id, Action::Create)?;
    validate_redirects(&request.redirect_uris)?;
    if request.name.trim().is_empty() || request.name.chars().count() > 64 {
        return Err(ApiError::from(libredev_common::Error::validation(
            "name must be 1..=64 characters.",
        )));
    }
    let (client, secret) = provider
        .create_client(
            query.organization_id,
            &request.name,
            &request.icon,
            &request.client_type,
            &request.redirect_uris,
            &request.scopes,
            Some(auth.user.id),
        )
        .await
        .map_err(api_from_rfc)?;
    record_audit(&state, &auth, AuditAction::Create, &client, &request.name).await;
    // The secret is returned exactly once, here. The response also names
    // the inventory row (`client_secret_id`): metadata only, it is the
    // handle the later inventory/retirement surfaces use.
    let mut body = serde_json::json!({
            "client_id": client.client_id,
            "organization_id": client.organization_id,
            "name": client.name,
            "icon": client.icon,
            "client_type": client.client_type,
            "redirect_uris": client.redirect_uris,
            "grant_types": client.grant_types,
            "scopes": client.scopes,
            "created_by": client.created_by,
            "created_at": client.created_at,
            "updated_at": client.updated_at,
    });
    if let Some(secret) = secret {
        body["client_secret"] = serde_json::Value::String(secret.secret);
        body["client_secret_id"] = serde_json::Value::String(secret.id.to_string());
    }
    Ok((StatusCode::CREATED, Json(body)))
}

async fn list_clients(
    state: State<AppState>,
    service: crate::authn::AuthService,
    auth: AuthContext,
    Query(query): Query<OrgQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let provider = provider(&state, service).await?;
    authorize_org_read(&provider, &auth, query.organization_id).await?;
    let clients = provider
        .list_clients(query.organization_id)
        .await
        .map_err(api_from_rfc)?;
    let items: Vec<serde_json::Value> = clients.iter().map(client_json).collect();
    Ok(Json(serde_json::json!({ "clients": items })))
}

async fn get_client(
    state: State<AppState>,
    service: crate::authn::AuthService,
    auth: AuthContext,
    Query(query): Query<OrgQuery>,
    axum::extract::Path(client_id): axum::extract::Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let provider = provider(&state, service).await?;
    authorize_org_read(&provider, &auth, query.organization_id).await?;
    let client = provider
        .get_client(query.organization_id, &client_id)
        .await
        .map_err(api_from_rfc)?;
    Ok(Json(client_json(&client)))
}

async fn update_client(
    state: State<AppState>,
    service: crate::authn::AuthService,
    auth: AuthContext,
    authz: Authorizer,
    Query(query): Query<OrgQuery>,
    axum::extract::Path(client_id): axum::extract::Path<String>,
    Json(request): Json<UpdateClientRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let provider = provider(&state, service).await?;
    authorize_org_write(&authz, &auth, query.organization_id, Action::Update)?;
    validate_redirects(&request.redirect_uris)?;
    let client = provider
        .update_client(
            query.organization_id,
            &client_id,
            &request.name,
            &request.icon,
            &request.redirect_uris,
            &request.grant_types,
            &request.scopes,
        )
        .await
        .map_err(api_from_rfc)?;
    record_audit(&state, &auth, AuditAction::Write, &client, &request.name).await;
    Ok(Json(client_json(&client)))
}

async fn delete_client(
    state: State<AppState>,
    service: crate::authn::AuthService,
    auth: AuthContext,
    authz: Authorizer,
    Query(query): Query<OrgQuery>,
    axum::extract::Path(client_id): axum::extract::Path<String>,
) -> Result<StatusCode, ApiError> {
    let provider = provider(&state, service).await?;
    authorize_org_write(&authz, &auth, query.organization_id, Action::Delete)?;
    let client = provider
        .get_client(query.organization_id, &client_id)
        .await
        .map_err(api_from_rfc)?;
    provider
        .delete_client(query.organization_id, &client_id)
        .await
        .map_err(api_from_rfc)?;
    record_audit(&state, &auth, AuditAction::Delete, &client, &client.name).await;
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /oauth2/clients/{client_id}/secret`: rotation is ADDITIVE. A
/// replacement credential is minted and stored while every existing
/// unexpired secret keeps verifying, so integrators can move without a
/// cut-over outage. The predecessor is retired explicitly afterwards —
/// through `DELETE .../secrets/{secret_id}` (which also revokes exactly
/// the grants that credential issued) or when it expires. The response
/// carries the new plaintext (once) plus the new row id; nothing else in
/// the body or the audit trail ever sees the plaintext.
async fn rotate_secret(
    state: State<AppState>,
    service: crate::authn::AuthService,
    auth: AuthContext,
    authz: Authorizer,
    Query(query): Query<OrgQuery>,
    axum::extract::Path(client_id): axum::extract::Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let provider = provider(&state, service).await?;
    authorize_org_write(&authz, &auth, query.organization_id, Action::Update)?;
    let client = provider
        .get_client(query.organization_id, &client_id)
        .await
        .map_err(api_from_rfc)?;
    if client.client_type == "public" {
        return Err(ApiError::from(libredev_common::Error::validation(
            "Public clients do not carry secrets.",
        )));
    }
    let secret = provider
        .issue_secret(client.id, None)
        .await
        .map_err(api_from_rfc)?;
    record_audit(
        &state,
        &auth,
        AuditAction::Write,
        &client,
        &format!("issue secret {}", secret.id),
    )
    .await;
    Ok(Json(serde_json::json!({
        "client_secret": secret.secret,
        "client_secret_id": secret.id.to_string(),
    })))
}

/// `GET /oauth2/clients/{client_id}/secrets`: the client's credential
/// inventory — metadata-only rows (`id`, masked `display_secret`,
/// `created_at`, `last_used_at`, `expires_at`), newest first. Hashes and
/// usable secrets never enter this shape, so the listing can be logged
/// and cached like any other metadata read.
async fn list_client_secrets(
    state: State<AppState>,
    service: crate::authn::AuthService,
    auth: AuthContext,
    Query(query): Query<OrgQuery>,
    axum::extract::Path(client_id): axum::extract::Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let provider = provider(&state, service).await?;
    authorize_org_read(&provider, &auth, query.organization_id).await?;
    let secrets = provider
        .list_secrets(query.organization_id, &client_id)
        .await
        .map_err(api_from_rfc)?;
    let items: Vec<serde_json::Value> = secrets
        .iter()
        .map(|row| {
            serde_json::json!({
                "id": row.id.to_string(),
                "display_secret": row.display_secret,
                "created_at": row.created_at,
                "last_used_at": row.last_used_at,
                "expires_at": row.expires_at,
            })
        })
        .collect();
    Ok(Json(serde_json::json!({ "secrets": items })))
}

/// `DELETE /oauth2/clients/{client_id}/secrets/{secret_id}`: retire ONE
/// credential. Grants minted through that secret (its `app_secret_id`
/// lineage, refresh successors included) are revoked with it in the same
/// transaction; grants issued under the client's other credentials
/// survive. This is the explicit half of rotation-with-grace.
async fn retire_client_secret(
    state: State<AppState>,
    service: crate::authn::AuthService,
    auth: AuthContext,
    authz: Authorizer,
    Query(query): Query<OrgQuery>,
    (axum::extract::Path(client_id), axum::extract::Path(secret_id)): (
        axum::extract::Path<String>,
        axum::extract::Path<Uuid>,
    ),
) -> Result<StatusCode, ApiError> {
    let provider = provider(&state, service).await?;
    authorize_org_write(&authz, &auth, query.organization_id, Action::Delete)?;
    let client = provider
        .get_client(query.organization_id, &client_id)
        .await
        .map_err(api_from_rfc)?;
    provider
        .retire_secret(query.organization_id, &client_id, secret_id)
        .await
        .map_err(api_from_rfc)?;
    record_audit(
        &state,
        &auth,
        AuditAction::Write,
        &client,
        &format!("retire secret {secret_id}"),
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}

fn client_json(client: &super::store::OAuth2Client) -> serde_json::Value {
    serde_json::json!({
        "client_id": client.client_id,
        "organization_id": client.organization_id,
        "name": client.name,
        "icon": client.icon,
        "client_type": client.client_type,
        "redirect_uris": client.redirect_uris,
        "grant_types": client.grant_types,
        "scopes": client.scopes,
        "has_secret": client.has_secret,
        "created_by": client.created_by,
        "created_at": client.created_at,
        "updated_at": client.updated_at,
    })
}

fn validate_redirects(uris: &[String]) -> Result<(), ApiError> {
    validate_redirects_rfc(uris).map_err(api_from_rfc)
}

/// RFC 7591 section 3.2.2 variant of [`validate_redirects`]: the
/// provider tree answers registration failures with the dedicated
/// `invalid_redirect_uri` code, not the envelope.
fn validate_redirects_rfc(uris: &[String]) -> Result<(), OAuth2Error> {
    if uris.is_empty() || uris.len() > 10 {
        return Err(OAuth2Error::invalid_redirect_uri(
            "redirect_uris must contain 1..=10 URIs.",
        ));
    }
    for uri in uris {
        let scheme_ok = uri.starts_with("https://")
            || uri.starts_with("http://localhost")
            || uri.starts_with("http://127.0.0.1");
        if !scheme_ok || uri.contains('#') {
            return Err(OAuth2Error::invalid_redirect_uri(
                "redirect_uris must be https (or http loopback) without fragments.",
            ));
        }
    }
    Ok(())
}

async fn record_audit(
    state: &AppState,
    auth: &AuthContext,
    action: AuditAction,
    client: &super::store::OAuth2Client,
    target: &str,
) {
    let resource = AuditResource::new(AuditResourceType::Oauth2App, client.client_id.clone())
        .with_target(target)
        .in_organization(client.organization_id)
        .deleted(action == AuditAction::Delete);
    let event = AuditEvent::background(action, resource).with_actor(crate::audit::AuditUser {
        id: auth.user.id,
        username: auth.user.username.clone(),
        name: auth.user.username.clone(),
        avatar_url: String::new(),
        email: auth.user.email.clone(),
        status: format!("{:?}", auth.user.status).to_lowercase(),
    });
    let _ = state.audit.record(&event).await;
}

// ----------------------------------------------------------------------
// Provider protocol tree (RFC tree)
// ----------------------------------------------------------------------

#[derive(Deserialize, Default)]
struct AuthorizeParams {
    client_id: Option<String>,
    #[serde(default)]
    redirect_uri: Option<String>,
    #[serde(default)]
    response_type: Option<String>,
    #[serde(default)]
    scope: Option<String>,
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    code_challenge: Option<String>,
    #[serde(default)]
    code_challenge_method: Option<String>,
}

impl AuthorizeParams {
    /// The browser puts the complete original authorization query on the
    /// decision POST. Older API clients put those parameters in the form;
    /// query values win when both are present.
    fn merge(self, fallback: Self) -> Self {
        Self {
            client_id: self.client_id.or(fallback.client_id),
            redirect_uri: self.redirect_uri.or(fallback.redirect_uri),
            response_type: self.response_type.or(fallback.response_type),
            scope: self.scope.or(fallback.scope),
            state: self.state.or(fallback.state),
            code_challenge: self.code_challenge.or(fallback.code_challenge),
            code_challenge_method: self
                .code_challenge_method
                .or(fallback.code_challenge_method),
        }
    }

    fn client_id(&self) -> Result<&str, OAuth2Error> {
        self.client_id
            .as_deref()
            .ok_or_else(|| OAuth2Error::invalid_request("client_id is required."))
    }

    fn response_type(&self) -> &str {
        self.response_type.as_deref().unwrap_or("code")
    }
}

#[derive(Deserialize, Default)]
struct AuthorizeForm {
    #[serde(flatten)]
    params: AuthorizeParams,
    /// `"true"` approves and `"false"` denies. A decision is required so a
    /// form-less browser POST can never fall back to the old JSON consent
    /// payload.
    #[serde(default)]
    approve: Option<String>,
}

async fn load_consent(
    provider: &OAuth2Provider,
    params: &AuthorizeParams,
) -> Result<super::service::ConsentRequest, OAuth2Error> {
    provider
        .consent_request(
            params.client_id()?,
            params.redirect_uri.as_deref(),
            params.response_type(),
            params.scope.as_deref(),
            params.code_challenge.as_deref(),
            params.code_challenge_method.as_deref(),
            params.state.as_deref(),
        )
        .await
}

/// Keep the raw query, including unknown and repeated parameters, when
/// handing the browser to the dedicated Svelte route.
fn consent_ui_location(uri: &axum::http::Uri) -> String {
    let query = uri
        .query()
        .map_or_else(String::new, |query| format!("?{query}"));
    format!("/consent{query}")
}

fn login_location(return_to: &str) -> String {
    format!("/login?redirect_uri={}", percent_encode(return_to))
}

async fn authorize_prompt(
    state: State<AppState>,
    service: crate::authn::AuthService,
    auth: Option<AuthContext>,
    Query(query): Query<AuthorizeParams>,
    OriginalUri(uri): OriginalUri,
    Extension(limiter): Extension<RateLimiter>,
    ClientIp(ip): ClientIp,
) -> Result<Response, OAuth2Error> {
    let consent_location = consent_ui_location(&uri);
    if auth.is_none() {
        // Return to the original authorization URL with its raw query. The
        // login page's native fallback for a server-owned path then repeats
        // this GET after the session has been established.
        let return_to = uri
            .path_and_query()
            .map_or_else(|| uri.path().to_owned(), |path| path.as_str().to_owned());
        return Ok(redirect_found(&login_location(&return_to)));
    }
    rate_limit(&limiter, ClientIp(ip))?;
    let provider = provider_rfc(&state, service)?;
    // Validate before rendering the UI. In particular, an unregistered
    // callback must never become a redirect target in the consent page.
    load_consent(&provider, &query).await?;
    Ok(redirect_found(&consent_location))
}

/// JSON data source for the dedicated `/consent` Svelte route. The normal
/// browser entry point is `/oauth2/authorize`, which redirects here first.
async fn consent_details(
    state: State<AppState>,
    service: crate::authn::AuthService,
    auth: Option<AuthContext>,
    Query(query): Query<AuthorizeParams>,
    Extension(limiter): Extension<RateLimiter>,
    ClientIp(ip): ClientIp,
) -> Result<Response, OAuth2Error> {
    let auth = session(auth.as_ref())?;
    rate_limit(&limiter, ClientIp(ip))?;
    let provider = provider_rfc(&state, service)?;
    let consent = load_consent(&provider, &query).await?;
    // Consent details are a read of the subject's grant surface: the
    // subject-authorization helper requires `Read` authority on the
    // owner-scoped `oauth2_app_code_token` and applies the same
    // requested-scope comparison the approval path enforces (a narrowed
    // restricted credential is refused at the details step too — it could
    // not approve what it is being shown).
    provider
        .authorize_subject(&auth, Action::Read, auth.user.id, &consent.requested_scopes)
        .await?;
    Ok((
        json_headers(),
        Json(serde_json::json!({
            "consent": consent,
            "subject": { "username": auth.user.username, "email": auth.user.email },
        })),
    )
        .into_response())
}

#[allow(clippy::too_many_arguments)] // RFC 6749 authorization-request parameter surface
async fn authorize(
    state: State<AppState>,
    service: crate::authn::AuthService,
    auth: Option<AuthContext>,
    headers: HeaderMap,
    Query(query): Query<AuthorizeParams>,
    Extension(limiter): Extension<RateLimiter>,
    ClientIp(ip): ClientIp,
    form: Result<Form<AuthorizeForm>, axum::extract::rejection::FormRejection>,
) -> Result<Response, OAuth2Error> {
    let auth = session(auth.as_ref())?;
    rate_limit(&limiter, ClientIp(ip))?;
    let form = form.map_err(|_| OAuth2Error::invalid_request("Malformed form body."))?;
    let Form(AuthorizeForm {
        params: form_params,
        approve,
    }) = form;
    let params = query.merge(form_params);
    let provider = provider_rfc(&state, service)?;
    let deny = match approve.as_deref() {
        Some("true") => false,
        Some("false") => true,
        _ => {
            return Err(OAuth2Error::invalid_request(
                "approve must be true or false.",
            ));
        }
    };
    let client_id = params.client_id()?;
    let response_type = params.response_type();
    // Validate first so denial only ever redirects to a registered URI.
    let pending = provider
        .validate_authorization(
            client_id,
            params.redirect_uri.as_deref(),
            response_type,
            params.scope.as_deref(),
            params.code_challenge.as_deref(),
            params.code_challenge_method.as_deref(),
        )
        .await?;
    if deny {
        let mut response_params = vec![
            ("error", "access_denied"),
            ("error_description", "consent denied"),
        ];
        if let Some(state) = params.state.as_deref() {
            response_params.push(("state", state));
        }
        let location = callback_location(&pending.redirect_uri, &response_params)?;
        return Ok(decision_response(&headers, &location));
    }
    // Subject authorization BEFORE the approval: the credential must hold
    // Create authority on the subject-owner-scoped `oauth2_app_code_token`
    // resource AND provably carry every requested scope, or no code is
    // ever stored. Denials are RFC JSON — this runs before the code (and
    // before `store_code`), so nothing is burned or redirected half-done.
    provider
        .authorize_subject(&auth, Action::Create, auth.user.id, &pending.scopes)
        .await?;
    let (code, redirect_uri, state_param) = provider
        .approve(
            &auth.user,
            client_id,
            params.redirect_uri.as_deref(),
            response_type,
            params.scope.as_deref(),
            params.code_challenge.as_deref(),
            params.code_challenge_method.as_deref(),
            params.state.as_deref(),
        )
        .await?;
    let mut response_params = vec![("code", code.as_str())];
    if let Some(state) = state_param.as_deref() {
        response_params.push(("state", state));
    }
    let location = callback_location(&redirect_uri, &response_params)?;
    Ok(decision_response(&headers, &location))
}

/// Add an `OAuth2` response to a registered callback without discarding its
/// own query. Reserved response fields are replaced so a stored `code` or
/// `error` cannot shadow the fresh authorization result.
fn callback_location(redirect_uri: &str, response: &[(&str, &str)]) -> Result<String, OAuth2Error> {
    let mut url = url::Url::parse(redirect_uri).map_err(|_| {
        OAuth2Error::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "server_error",
            "One of the application's registered redirect URIs is not usable.",
        )
    })?;
    if url.fragment().is_some() {
        return Err(OAuth2Error::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "server_error",
            "One of the application's registered redirect URIs is not usable.",
        ));
    }
    let retained: Vec<(String, String)> = url
        .query_pairs()
        .filter(|(key, _)| {
            let key = key.as_ref();
            key != "code" && key != "error" && key != "error_description" && key != "state"
        })
        .map(|(key, value)| (key.into_owned(), value.into_owned()))
        .collect();
    url.set_query(None);
    {
        let mut query = url.query_pairs_mut();
        for (key, value) in retained {
            query.append_pair(&key, &value);
        }
        for (key, value) in response {
            query.append_pair(key, value);
        }
    }
    Ok(url.to_string())
}

fn wants_json(headers: &HeaderMap) -> bool {
    headers
        .get(header::ACCEPT)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|accept| {
            accept
                .split(',')
                .any(|value| value.trim().starts_with("application/json"))
        })
}

/// The Svelte page asks for JSON so it can navigate itself instead of having
/// fetch follow a cross-origin OAuth callback. Existing API clients retain
/// the protocol's ordinary 302 response.
fn decision_response(headers: &HeaderMap, location: &str) -> Response {
    if wants_json(headers) {
        return (
            json_headers(),
            Json(serde_json::json!({ "redirect": location })),
        )
            .into_response();
    }
    redirect_found(location)
}

fn redirect_found(location: &str) -> Response {
    (
        StatusCode::FOUND,
        [
            (header::LOCATION, location.to_owned()),
            (header::CACHE_CONTROL, super::error::NOSTORE.to_owned()),
        ],
    )
        .into_response()
}

#[derive(Deserialize)]
struct TokenForm {
    grant_type: String,
    #[serde(default)]
    code: Option<String>,
    #[serde(default)]
    redirect_uri: Option<String>,
    #[serde(default)]
    code_verifier: Option<String>,
    #[serde(default)]
    refresh_token: Option<String>,
    #[serde(default)]
    client_id: Option<String>,
    #[serde(default)]
    client_secret: Option<String>,
}

async fn tokens(
    state: State<AppState>,
    headers: HeaderMap,
    Extension(limiter): Extension<RateLimiter>,
    ClientIp(ip): ClientIp,
    auth: crate::authn::AuthService,
    form: Result<Form<TokenForm>, axum::extract::rejection::FormRejection>,
) -> Result<Response, OAuth2Error> {
    rate_limit(&limiter, ClientIp(ip))?;
    let provider = provider_rfc(&state, auth)?;
    let form = form.map_err(|_| OAuth2Error::invalid_request("Malformed form body."))?;
    let (client_id, secret) = client_credentials(
        &headers,
        form.client_id.as_deref(),
        form.client_secret.as_deref(),
    )?;
    // The credential row that authenticated the call is threaded into the
    // issuance so the grant carries its `app_secret_id` lineage: retiring
    // that secret later revokes exactly these tokens.
    let (client, app_secret_id) = provider
        .authenticate_client_with_secret(&client_id, secret.as_deref())
        .await?;
    let response: TokenResponse = match form.grant_type.as_str() {
        "authorization_code" => {
            let code = form
                .code
                .clone()
                .ok_or_else(|| OAuth2Error::invalid_request("code is required."))?;
            provider
                .exchange_code(
                    &client,
                    &code,
                    form.redirect_uri.as_deref(),
                    form.code_verifier.as_deref(),
                    app_secret_id,
                )
                .await?
        }
        "refresh_token" => {
            let refresh = form
                .refresh_token
                .clone()
                .ok_or_else(|| OAuth2Error::invalid_request("refresh_token is required."))?;
            provider.refresh(&client, &refresh, app_secret_id).await?
        }
        other => {
            let _ = other;
            return Err(OAuth2Error::unsupported_grant_type(
                "Only authorization_code and refresh_token grants are supported.",
            ));
        }
    };
    Ok((json_headers(), Json(response)).into_response())
}

#[derive(Deserialize)]
struct RevokeForm {
    token: String,
    #[serde(default)]
    #[allow(dead_code)] // RFC 7009 hint: accepted for wire compatibility, ignored by lookup
    token_type_hint: Option<String>,
    #[serde(default)]
    client_id: Option<String>,
    #[serde(default)]
    client_secret: Option<String>,
}

async fn revoke(
    state: State<AppState>,
    headers: HeaderMap,
    Extension(limiter): Extension<RateLimiter>,
    ClientIp(ip): ClientIp,
    auth: crate::authn::AuthService,
    form: Result<Form<RevokeForm>, axum::extract::rejection::FormRejection>,
) -> Result<Response, OAuth2Error> {
    rate_limit(&limiter, ClientIp(ip))?;
    let provider = provider_rfc(&state, auth)?;
    let form = form.map_err(|_| OAuth2Error::invalid_request("Malformed form body."))?;
    let (client_id, secret) = client_credentials(
        &headers,
        form.client_id.as_deref(),
        form.client_secret.as_deref(),
    )?;
    let client = provider
        .authenticate_client(&client_id, secret.as_deref())
        .await?;
    // RFC 7009: always 200 for well-formed requests.
    provider.revoke(&client, &form.token).await?;
    Ok((json_headers(), Json(serde_json::json!({}))).into_response())
}

async fn delete_user_tokens(
    state: State<AppState>,
    service: crate::authn::AuthService,
    auth: Option<AuthContext>,
    Query(query): Query<DeleteTokensQuery>,
) -> Result<Response, OAuth2Error> {
    let auth = session(auth.as_ref())?;
    let provider = provider_rfc(&state, service)?;
    // Revocation is a `Delete` operation on the subject's own grant
    // surface: the subject-authorization helper rejects restricted
    // credentials that cannot prove that authority before anything is
    // revoked.
    provider
        .authorize_subject(&auth, Action::Delete, auth.user.id, &[])
        .await?;
    // `client_id` is REQUIRED: this endpoint removes one application's
    // grants (codes + tokens + backing api keys) for the calling subject.
    // The old no-argument form purged every grant the subject held, which
    // silently destroyed unrelated applications' credentials; the explicit
    // all-apps purge lives on the management tree
    // (`DELETE /api/v1/oauth2/grants`).
    let client_id = query
        .client_id
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| {
            OAuth2Error::invalid_request(
                "client_id is required; this endpoint revokes one application's grants.",
            )
        })?;
    let summary = provider.revoke_user_app(auth.user.id, client_id).await?;
    Ok((
        json_headers(),
        Json(serde_json::json!({
            "revoked": summary.grants,
            "codes": summary.codes,
        })),
    )
        .into_response())
}

/// `GET /oauth2/grants` (management tree): the caller's authorized
/// applications. `user_id` selects another subject (`me`, a user id, or an
/// exact username); reading another user's grants requires the site-owner
/// bit (the same tables the client CRUD authorization reads). Unknown
/// subjects 404; non-owner callers asking for someone else 403.
async fn list_grants(
    state: State<AppState>,
    service: crate::authn::AuthService,
    auth: AuthContext,
    Query(query): Query<GrantsQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let provider = provider(&state, service).await?;
    let subject = resolve_grant_subject(&provider, &auth, query.user_id.as_deref()).await?;
    // Read authority on the SUBJECT-owner-scoped resource: the subject's
    // own floor covers `me`; naming another subject only fires through an
    // actual role grant (the site wildcard), and every restricted
    // credential is intersected with its own scope.
    provider
        .authorize_subject(&auth, Action::Read, subject, &[])
        .await
        .map_err(api_from_rfc)?;
    let grants = provider
        .list_user_apps(subject)
        .await
        .map_err(api_from_rfc)?;
    let items: Vec<serde_json::Value> = grants.iter().map(grant_json).collect();
    Ok(Json(serde_json::json!({ "grants": items })))
}

/// `DELETE /oauth2/grants/{client_id}` (management tree): revoke the
/// calling subject's grants to one application — its codes, grant rows,
/// and backing api keys. Subject-scoped by construction: there is no
/// `user_id` parameter; cross-user cleanup goes through the fleet token
/// API or client deletion.
async fn revoke_app_grants(
    state: State<AppState>,
    service: crate::authn::AuthService,
    auth: AuthContext,
    axum::extract::Path(client_id): axum::extract::Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let provider = provider(&state, service).await?;
    let client_id = client_id.trim();
    if client_id.is_empty() {
        return Err(ApiError::from(libredev_common::Error::validation(
            "client_id is required.",
        )));
    }
    provider
        .authorize_subject(&auth, Action::Delete, auth.user.id, &[])
        .await
        .map_err(api_from_rfc)?;
    let summary = provider
        .revoke_user_app(auth.user.id, client_id)
        .await
        .map_err(api_from_rfc)?;
    record_grant_audit(
        &state,
        &auth,
        client_id,
        "application",
        summary.grants,
        summary.codes,
    )
    .await;
    Ok(Json(serde_json::json!({
        "revoked": summary.grants,
        "codes": summary.codes,
    })))
}

/// `DELETE /oauth2/grants` (management tree): the explicit all-apps purge
/// for the calling subject (the behavior the provider-tree endpoint used
/// to have as a silent default). No body, no parameters — the route itself
/// is the confirmation; the UI keeps the destructive action behind a
/// dialog.
async fn revoke_all_grants(
    state: State<AppState>,
    service: crate::authn::AuthService,
    auth: AuthContext,
) -> Result<Json<serde_json::Value>, ApiError> {
    let provider = provider(&state, service).await?;
    provider
        .authorize_subject(&auth, Action::Delete, auth.user.id, &[])
        .await
        .map_err(api_from_rfc)?;
    let summary = provider
        .store()
        .revoke_user_tokens(auth.user.id)
        .await
        .map_err(ApiError::from)?;
    record_grant_audit(
        &state,
        &auth,
        "all",
        "all-applications",
        summary.grants,
        summary.codes,
    )
    .await;
    Ok(Json(serde_json::json!({
        "revoked": summary.grants,
        "codes": summary.codes,
    })))
}

#[derive(Deserialize)]
struct DeleteTokensQuery {
    #[serde(default)]
    client_id: Option<String>,
}

#[derive(Deserialize)]
struct GrantsQuery {
    /// `me` (default), a user id, or an exact username. Only the site
    /// owner may name a subject other than themselves.
    #[serde(default)]
    user_id: Option<String>,
}

async fn resolve_grant_subject(
    provider: &OAuth2Provider,
    auth: &AuthContext,
    user_id: Option<&str>,
) -> Result<Uuid, ApiError> {
    let principal = user_id.map(str::trim).filter(|value| !value.is_empty());
    let Some(principal) = principal else {
        return Ok(auth.user.id);
    };
    if principal.eq_ignore_ascii_case("me") {
        return Ok(auth.user.id);
    }
    let subject = provider
        .store()
        .user_id_by_principal(principal)
        .await
        .map_err(ApiError::from)?
        .ok_or_else(|| ApiError::from(libredev_common::Error::not_found()))?;
    if subject == auth.user.id {
        return Ok(subject);
    }
    let site_owner = provider
        .store()
        .is_site_owner(auth.user.id)
        .await
        .map_err(ApiError::from)?;
    if site_owner {
        return Ok(subject);
    }
    // The subject exists (checked above) but the caller may not read their
    // grants: a refusal, not a 404 that would pretend otherwise.
    Err(ApiError::from(libredev_common::Error::forbidden(
        "Only the subject or a site owner may list their authorized applications.",
    )))
}

fn grant_json(grant: &super::store::GrantView) -> serde_json::Value {
    serde_json::json!({
        "client_id": grant.client_id,
        "organization_id": grant.organization_id,
        "name": grant.name,
        "icon": grant.icon,
        "client_type": grant.client_type,
        "scopes": grant.scopes,
        "granted_at": grant.granted_at,
        "last_used_at": grant.last_used_at,
        "access_expires_at": grant.access_expires_at,
        "refresh_expires_at": grant.refresh_expires_at,
        "active_grants": grant.active_grants,
        "pending_codes": grant.pending_codes,
    })
}

/// Grant revocations name the affected application (or `all`) and carry the
/// counts; no secrets or token material ever enters the trail.
#[allow(clippy::too_many_arguments)]
async fn record_grant_audit(
    state: &AppState,
    auth: &AuthContext,
    client_id: &str,
    scope: &str,
    grants: u64,
    codes: u64,
) {
    let resource = AuditResource::new(AuditResourceType::Oauth2App, client_id)
        .with_target(format!("revoke-grants:{scope}"))
        .deleted(true);
    let event = AuditEvent::background(AuditAction::Delete, resource)
        .with_actor(crate::audit::AuditUser {
            id: auth.user.id,
            username: auth.user.username.clone(),
            name: auth.user.username.clone(),
            avatar_url: String::new(),
            email: auth.user.email.clone(),
            status: format!("{:?}", auth.user.status).to_lowercase(),
        })
        .with_additional(serde_json::json!({
            "subject_user_id": auth.user.id,
            "scope": scope,
            "revoked_grants": grants,
            "consumed_codes": codes,
        }));
    let _ = state.audit.record(&event).await;
}

/// `GET /.well-known/oauth-authorization-server` (RFC 8414): discovery
/// built from the mounted provider endpoints plus the deployment issuer
/// (configured `access_url`, else the request `Origin`).
async fn authorization_server_metadata(
    state: State<AppState>,
    service: crate::authn::AuthService,
    headers: HeaderMap,
) -> Result<Response, OAuth2Error> {
    let provider = provider_rfc(&state, service)?;
    // Discovery advertises registration only when it actually answers;
    // token/revocation metadata stays unconditionally (existing clients
    // keep exchanging tokens when new registrations are turned off).
    let registration_enabled =
        super::settings::dynamic_registration_enabled(state.db.as_ref()).await?;
    Ok((
        json_headers(),
        Json(provider.discovery(&issuer_of(&state, &headers), registration_enabled)),
    )
        .into_response())
}

/// RFC 9728 protected-resource metadata tree prefix. Both the bare
/// document and the path form (`{prefix}/{resource-path}`) are the
/// spec-defined discovery URLs for a resource server reachable at a
/// path below the origin.
const PROTECTED_RESOURCE_PREFIX: &str = "/.well-known/oauth-protected-resource";

/// `GET /.well-known/oauth-protected-resource[/{resource-path}]`:
/// RFC 9728 Protected Resource Metadata. Provider-gated (the router
/// layer hides the whole tree as the ordinary `404` while the provider
/// is disabled). The suffix is validated strictly: only conservative
/// path characters are accepted, and anything malformed or unexpected
/// answers the same hidden `404` as an unknown route rather than
/// reflecting attacker-controlled bytes into the document.
async fn protected_resource_metadata(
    state: State<AppState>,
    uri: OriginalUri,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let issuer = issuer_of(&state, &headers);
    let resource = protected_resource_uri(uri.path(), &issuer)?;
    Ok((
        json_headers(),
        Json(super::service::protected_resource_metadata(
            &resource, &issuer,
        )),
    )
        .into_response())
}

/// Derive the documented `resource` from the request path. The bare
/// prefix documents the origin itself; a path suffix documents
/// `{issuer}{suffix}`. Rejects empty segments, dot segments, encoded
/// separators, and any character outside the conservative unreserved
/// path vocabulary (`A-Za-z0-9-._~@:`) plus `/` — an invalid suffix is
/// not a known resource, so it answers the hidden `404`.
fn protected_resource_uri(path: &str, issuer: &str) -> Result<String, ApiError> {
    let hidden = || ApiError::from(libredev_common::Error::not_found());
    let Some(suffix) = path.strip_prefix(PROTECTED_RESOURCE_PREFIX) else {
        return Err(hidden());
    };
    if suffix.is_empty() {
        return Ok(issuer.to_owned());
    }
    let Some(tail) = suffix.strip_prefix('/') else {
        return Err(hidden());
    };
    if tail.is_empty()
        || tail.split('/').any(|segment| {
            segment.is_empty()
                || segment == "."
                || segment == ".."
                || !segment.bytes().all(|byte| {
                    byte.is_ascii_alphanumeric()
                        || matches!(byte, b'-' | b'.' | b'_' | b'~' | b'@' | b':')
                })
        })
    {
        return Err(hidden());
    }
    Ok(format!("{issuer}/{tail}"))
}

/// RFC 7591 dynamic client registration request (the subset of client
/// metadata the provider understands).
#[derive(Deserialize)]
struct RegistrationRequest {
    #[serde(default)]
    client_name: Option<String>,
    #[serde(default)]
    redirect_uris: Vec<String>,
    #[serde(default)]
    grant_types: Option<Vec<String>>,
    #[serde(default)]
    response_types: Option<Vec<String>>,
    /// `client_secret_basic` (the default, confidential) or `none`
    /// (public, PKCE-constrained); anything else is refused.
    #[serde(default)]
    token_endpoint_auth_method: Option<String>,
    /// Space-delimited scope request (RFC 7591 section 2).
    #[serde(default)]
    scope: Option<String>,
}

/// `POST /oauth2/register`: RFC 7591 Dynamic Client Registration.
///
/// Gating decision: registration is public but admission-controlled.
/// The spec corpus carries no gate (spec 02 lists this route with auth
/// class `pub` and names it in the spec-fixed path set), so the endpoint
/// stays mounted with the provider tree — but a deployment switch gates
/// admission ([`super::settings`], off by default): with
/// `allow_dynamic_registration` off the endpoint answers the RFC-shaped
/// `403 invalid_request`, and discovery stops advertising it. An
/// always-open anonymous client factory is the safety gap the switch
/// exists to close; the reference implementation carries the same
/// posture. Turning it off never touches token exchange: existing
/// clients keep using `/oauth2/token` and `/oauth2/revoke`.
///
/// Registered clients land in the deployment's default organization,
/// the same landing organization the login flows give new subjects, and
/// carry `created_by = NULL` because no user authenticated the
/// registration. `registration_client_uri` is omitted from the response:
/// the RFC makes it optional and no RFC 7592 management surface is
/// mandated or mounted, so advertising one would lie.
async fn register_client(
    state: State<AppState>,
    Extension(limiter): Extension<RateLimiter>,
    ClientIp(ip): ClientIp,
    auth: crate::authn::AuthService,
    body: Result<Json<RegistrationRequest>, axum::extract::rejection::JsonRejection>,
) -> Result<Response, OAuth2Error> {
    rate_limit(&limiter, ClientIp(ip))?;
    let provider = provider_rfc(&state, auth)?;
    if !super::settings::dynamic_registration_enabled(state.db.as_ref()).await? {
        return Err(OAuth2Error::new(
            StatusCode::FORBIDDEN,
            "invalid_request",
            "Dynamic client registration is disabled on this deployment.",
        ));
    }
    let request = body.map_err(|_| OAuth2Error::invalid_request("Malformed JSON body."))?;
    // Only the authorization-code flow exists on this provider (spec 10).
    if let Some(response_types) = &request.response_types
        && let Some(unsupported) = response_types.iter().find(|typ| typ.as_str() != "code")
    {
        return Err(OAuth2Error::invalid_client_metadata(format!(
            "response_type {unsupported} is not supported; only code is."
        )));
    }
    let grant_types = match &request.grant_types {
        Some(grants) if !grants.is_empty() => {
            for grant in grants {
                if !super::service::GRANT_TYPES.contains(&grant.as_str()) {
                    return Err(OAuth2Error::invalid_client_metadata(format!(
                        "grant_type {grant} is not supported."
                    )));
                }
            }
            grants.clone()
        }
        // RFC 7591 section 3: absent metadata takes the server default,
        // which is the full set this provider implements.
        _ => default_grant_types(),
    };
    let client_type = match request.token_endpoint_auth_method.as_deref() {
        None | Some("client_secret_basic") => "confidential",
        Some("none") => "public",
        Some(other) => {
            return Err(OAuth2Error::invalid_client_metadata(format!(
                "token_endpoint_auth_method {other} is not supported; \
                 use client_secret_basic or none."
            )));
        }
    };
    // The only flow here is authorization_code, which RFC 7591 section 2
    // makes redirect_uris dependent on: required whenever that grant is
    // requested, so an empty list is a registration failure.
    validate_redirects_rfc(&request.redirect_uris)?;
    let client_name = match request.client_name.as_deref().map(str::trim) {
        Some(name) if name.is_empty() || name.chars().count() > 64 => {
            return Err(OAuth2Error::invalid_client_metadata(
                "client_name must be 1..=64 characters when present.",
            ));
        }
        Some(name) => name.to_owned(),
        None => "dynamic".to_owned(),
    };
    let scopes = request.scope.as_deref().map_or_else(Vec::new, |scope| {
        scope.split_whitespace().map(str::to_owned).collect()
    });
    let organization_id = provider
        .store()
        .default_organization_id()
        .await
        .map_err(|_| {
            OAuth2Error::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                "Internal organization lookup failure.",
            )
        })?
        .ok_or_else(|| {
            OAuth2Error::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                "The deployment has no default organization.",
            )
        })?;
    let (client, secret) = provider
        .register_client(
            organization_id,
            &client_name,
            client_type,
            &request.redirect_uris,
            &grant_types,
            &scopes,
        )
        .await?;
    // RFC 7591 section 3.2.1: 201 with the registered metadata echoed.
    let mut body = serde_json::json!({
        "client_id": client.client_id,
        "client_id_issued_at": client.created_at.timestamp(),
        "client_name": client.name,
        "redirect_uris": client.redirect_uris,
        "grant_types": client.grant_types,
        "response_types": ["code"],
        "token_endpoint_auth_method": if client_type == "public" { "none" } else { "client_secret_basic" },
        "scope": client.scopes.join(" "),
    });
    if let Some(secret) = secret {
        body["client_secret"] = serde_json::Value::String(secret.secret);
        // RFC 7591 sentinel: 0 means the secret never expires.
        body["client_secret_expires_at"] = serde_json::json!(0);
    }
    Ok((StatusCode::CREATED, json_headers(), Json(body)).into_response())
}

/// Session-required provider routes answer the RFC tree even when the
/// session is missing (`login_required` is not an RFC code, but the
/// `error`/`error_description` shape is preserved).
fn session(auth: Option<&AuthContext>) -> Result<&AuthContext, OAuth2Error> {
    auth.ok_or_else(|| {
        OAuth2Error::new(
            StatusCode::UNAUTHORIZED,
            "login_required",
            "A browser session is required for this endpoint.",
        )
    })
}

fn client_credentials(
    headers: &HeaderMap,
    form_id: Option<&str>,
    form_secret: Option<&str>,
) -> Result<(String, Option<String>), OAuth2Error> {
    if let Some(value) = headers.get(header::AUTHORIZATION) {
        let value = value.to_str().unwrap_or_default();
        if let Some(encoded) = value.strip_prefix("Basic ") {
            if let Ok(decoded) = base64::engine::general_purpose::STANDARD.decode(encoded)
                && let Ok(text) = String::from_utf8(decoded)
                && let Some((id, secret)) = text.split_once(':')
            {
                return Ok((id.to_owned(), Some(secret.to_owned())));
            }
            return Err(OAuth2Error::invalid_client("Malformed Basic credentials."));
        }
        return Err(OAuth2Error::invalid_client(
            "Only the Basic client-authentication scheme is supported.",
        ));
    }
    let client_id = form_id
        .ok_or_else(|| OAuth2Error::invalid_request("client_id is required for public clients."))?;
    Ok((client_id.to_owned(), form_secret.map(str::to_owned)))
}

fn api_from_rfc(error: OAuth2Error) -> ApiError {
    let status = error.status;
    let message = error.description.unwrap_or_else(|| error.code.to_owned());
    match status {
        StatusCode::BAD_REQUEST => ApiError::from(libredev_common::Error::validation(message)),
        StatusCode::UNAUTHORIZED => ApiError::from(libredev_common::Error::unauthorized(message)),
        StatusCode::FORBIDDEN => ApiError::from(libredev_common::Error::forbidden(message)),
        StatusCode::NOT_FOUND => ApiError::from(libredev_common::Error::not_found()),
        _ => ApiError::from(libredev_common::Error::internal(message)),
    }
}

use axum::extract::Extension;
use base64::Engine as _;

fn percent_encode(value: &str) -> String {
    use std::fmt::Write as _;

    let mut out = String::with_capacity(value.len());
    for byte in value.as_bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(*byte as char);
            }
            other => {
                let _ = write!(out, "%{other:02X}");
            }
        }
    }
    out
}

#[cfg(test)]
mod consent_handler_tests {
    use super::*;

    #[test]
    fn consent_redirect_keeps_the_raw_query() {
        let uri: axum::http::Uri =
            "/oauth2/authorize?client_id=client_x&custom=one&custom=two&state=a%20b"
                .parse()
                .expect("uri");
        assert_eq!(
            consent_ui_location(&uri),
            "/consent?client_id=client_x&custom=one&custom=two&state=a%20b"
        );
    }

    #[test]
    fn callback_preserves_registered_query_and_replaces_reserved_fields() {
        let location = callback_location(
            "https://app.example.com/callback?tenant=one&code=old&error=old",
            &[("code", "new"), ("state", "a b")],
        )
        .expect("callback");
        let url = url::Url::parse(&location).expect("callback URL");
        let query: Vec<(String, String)> = url
            .query_pairs()
            .map(|(key, value)| (key.into_owned(), value.into_owned()))
            .collect();
        assert!(query.contains(&("tenant".to_owned(), "one".to_owned())));
        assert!(query.contains(&("code".to_owned(), "new".to_owned())));
        assert!(query.contains(&("state".to_owned(), "a b".to_owned())));
        assert!(
            !query
                .iter()
                .any(|(key, value)| key == "error" && value == "old")
        );
    }
}
