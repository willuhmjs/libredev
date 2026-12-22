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
//!   `/revoke`, `/register`.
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

use axum::extract::{Form, Query, Request, State};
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
/// spec-fixed singular path.
pub fn oauth2_provider_router(auth: crate::authn::AuthService) -> Router<AppState> {
    Router::new()
        .route("/authorize", get(authorize_prompt).post(authorize))
        .route("/token", post(tokens).delete(delete_user_tokens))
        .route("/tokens", delete(delete_user_tokens))
        .route("/register", post(register_client))
        .route("/revoke", post(revoke))
        .layer(AddExtensionLayer::new(auth))
        .layer(AddExtensionLayer::new(RateLimiter::per_minute(60)))
        .layer(axum::middleware::from_fn(no_store))
}

/// RFC 8414 authorization-server metadata at the spec-fixed root path
/// `/.well-known/oauth-authorization-server` (spec 02 "`OAuth2` provider"
/// row; public). Public GET, so the route-layer CSRF check never fires;
/// `no-store` matches the provider tree (spec 10 "Cookie and header
/// matrix"). Merge into [`crate::router::base_router`] at the listener
/// root.
pub fn oauth2_wellknown_router(auth: crate::authn::AuthService) -> Router<AppState> {
    Router::new()
        .route(
            "/.well-known/oauth-authorization-server",
            get(authorization_server_metadata),
        )
        .layer(AddExtensionLayer::new(auth))
        .layer(axum::middleware::from_fn(no_store))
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

fn provider(state: &AppState, auth: crate::authn::AuthService) -> Result<OAuth2Provider, ApiError> {
    let db = state.db.clone().ok_or_else(|| {
        ApiError::from(libredev_common::Error::unavailable(
            "OAuth2 provider requires the database.",
        ))
    })?;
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

/// Effective caller checks: `oauth2_app:manage` scope (or the session
/// wildcard) plus either site-owner or organization membership, read
/// from the same tables the audit lane trusts. Non-members get 404 on
/// reads and 403 on writes so existence never leaks cross-org.
async fn authorize_org_call(
    provider: &OAuth2Provider,
    auth: &AuthContext,
    organization_id: Uuid,
    write: bool,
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
    if write {
        Err(ApiError::from(libredev_common::Error::forbidden(
            "Organization access denied.",
        )))
    } else {
        Err(ApiError::from(libredev_common::Error::not_found()))
    }
}

async fn create_client(
    state: State<AppState>,
    service: crate::authn::AuthService,
    auth: AuthContext,
    Query(query): Query<OrgQuery>,
    Json(request): Json<CreateClientRequest>,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    let provider = provider(&state, service)?;
    authorize_org_call(&provider, &auth, query.organization_id, true).await?;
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
    // The secret is returned exactly once, here.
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
    }
    Ok((StatusCode::CREATED, Json(body)))
}

async fn list_clients(
    state: State<AppState>,
    service: crate::authn::AuthService,
    auth: AuthContext,
    Query(query): Query<OrgQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let provider = provider(&state, service)?;
    authorize_org_call(&provider, &auth, query.organization_id, false).await?;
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
    let provider = provider(&state, service)?;
    authorize_org_call(&provider, &auth, query.organization_id, false).await?;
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
    Query(query): Query<OrgQuery>,
    axum::extract::Path(client_id): axum::extract::Path<String>,
    Json(request): Json<UpdateClientRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let provider = provider(&state, service)?;
    authorize_org_call(&provider, &auth, query.organization_id, true).await?;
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
    Query(query): Query<OrgQuery>,
    axum::extract::Path(client_id): axum::extract::Path<String>,
) -> Result<StatusCode, ApiError> {
    let provider = provider(&state, service)?;
    authorize_org_call(&provider, &auth, query.organization_id, true).await?;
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

async fn rotate_secret(
    state: State<AppState>,
    service: crate::authn::AuthService,
    auth: AuthContext,
    Query(query): Query<OrgQuery>,
    axum::extract::Path(client_id): axum::extract::Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let provider = provider(&state, service)?;
    authorize_org_call(&provider, &auth, query.organization_id, true).await?;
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
    record_audit(&state, &auth, AuditAction::Write, &client, "rotate secret").await;
    Ok(Json(serde_json::json!({ "client_secret": secret.secret })))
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

#[derive(Deserialize)]
struct AuthorizeQuery {
    client_id: String,
    #[serde(default)]
    redirect_uri: Option<String>,
    #[serde(default = "default_response_type")]
    response_type: String,
    #[serde(default)]
    scope: Option<String>,
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    code_challenge: Option<String>,
    #[serde(default)]
    code_challenge_method: Option<String>,
}

#[derive(Deserialize)]
struct AuthorizeForm {
    client_id: String,
    #[serde(default)]
    redirect_uri: Option<String>,
    #[serde(default = "default_response_type")]
    response_type: String,
    #[serde(default)]
    scope: Option<String>,
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    code_challenge: Option<String>,
    #[serde(default)]
    code_challenge_method: Option<String>,
    /// `"true"` approves; `"false"` denies; absent returns the consent
    /// payload (the SPA posts back after the human clicks).
    #[serde(default)]
    approve: Option<String>,
}

fn default_response_type() -> String {
    "code".to_owned()
}

async fn authorize_prompt(
    state: State<AppState>,
    service: crate::authn::AuthService,
    auth: Option<AuthContext>,
    Query(query): Query<AuthorizeQuery>,
    Extension(limiter): Extension<RateLimiter>,
    ClientIp(ip): ClientIp,
) -> Result<Response, OAuth2Error> {
    let auth = session(auth.as_ref())?;
    rate_limit(&limiter, ClientIp(ip))?;
    let provider = provider_rfc(&state, service)?;
    let consent = provider
        .consent_request(
            &query.client_id,
            query.redirect_uri.as_deref(),
            &query.response_type,
            query.scope.as_deref(),
            query.code_challenge.as_deref(),
            query.code_challenge_method.as_deref(),
            query.state.as_deref(),
        )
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

async fn authorize(
    state: State<AppState>,
    service: crate::authn::AuthService,
    auth: Option<AuthContext>,
    Extension(limiter): Extension<RateLimiter>,
    ClientIp(ip): ClientIp,
    form: Result<Form<AuthorizeForm>, axum::extract::rejection::FormRejection>,
) -> Result<Response, OAuth2Error> {
    let auth = session(auth.as_ref())?;
    rate_limit(&limiter, ClientIp(ip))?;
    let form = form.map_err(|_| OAuth2Error::invalid_request("Malformed form body."))?;
    let provider = provider_rfc(&state, service)?;
    let deny = match form.approve.as_deref() {
        Some("true") => false,
        Some("false") => true,
        _ => {
            let consent = provider
                .consent_request(
                    &form.client_id,
                    form.redirect_uri.as_deref(),
                    &form.response_type,
                    form.scope.as_deref(),
                    form.code_challenge.as_deref(),
                    form.code_challenge_method.as_deref(),
                    form.state.as_deref(),
                )
                .await?;
            return Ok((
                json_headers(),
                Json(serde_json::json!({ "consent": consent })),
            )
                .into_response());
        }
    };
    // Validate first so denial only ever redirects to a registered URI.
    let pending = provider
        .validate_authorization(
            &form.client_id,
            form.redirect_uri.as_deref(),
            &form.response_type,
            form.scope.as_deref(),
            form.code_challenge.as_deref(),
            form.code_challenge_method.as_deref(),
        )
        .await?;
    if deny {
        let location = OAuth2Provider::denial_target(&pending.redirect_uri, form.state.as_deref());
        return Ok(redirect_found(&location));
    }
    let (code, redirect_uri, state_param) = provider
        .approve(
            &auth.user,
            &form.client_id,
            form.redirect_uri.as_deref(),
            &form.response_type,
            form.scope.as_deref(),
            form.code_challenge.as_deref(),
            form.code_challenge_method.as_deref(),
            form.state.as_deref(),
        )
        .await?;
    let mut location = format!("{redirect_uri}?code={}", percent_encode(&code));
    if let Some(state_param) = state_param {
        location.push_str("&state=");
        location.push_str(&percent_encode(&state_param));
    }
    Ok(redirect_found(&location))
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
    let client = provider
        .authenticate_client(&client_id, secret.as_deref())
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
                )
                .await?
        }
        "refresh_token" => {
            let refresh = form
                .refresh_token
                .clone()
                .ok_or_else(|| OAuth2Error::invalid_request("refresh_token is required."))?;
            provider.refresh(&client, &refresh).await?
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
) -> Result<Response, OAuth2Error> {
    let auth = session(auth.as_ref())?;
    let provider = provider_rfc(&state, service)?;
    let revoked = provider.revoke_user_tokens(auth.user.id).await?;
    Ok((
        json_headers(),
        Json(serde_json::json!({ "revoked": revoked })),
    )
        .into_response())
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
    Ok((
        json_headers(),
        Json(provider.discovery(&issuer_of(&state, &headers))),
    )
        .into_response())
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
/// Gating decision: registration is enabled unconditionally. The spec
/// corpus carries no gate: spec 02 lists this route with auth class
/// `pub` and names it in the spec-fixed path set, and spec 10 enumerates
/// it among the always-mounted provider routes alongside token and
/// revoke. Coder's product posture (registration only when an `OAuth2`
/// auth app enables it) appears nowhere in the corpus, and spec text
/// wins, so the endpoint is public like `POST /oauth2/revoke`.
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
