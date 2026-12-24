use axum::{
    Json, Router,
    extract::{Path, Query, Request, State, rejection::JsonRejection, rejection::QueryRejection},
    http::{HeaderValue, StatusCode, header, request::Parts},
    middleware::{Next, from_fn},
    response::{IntoResponse, Response},
    routing::{delete, get, post, put},
};
use chrono::{Duration as ChronoDuration, Utc};
use libredev_types::auth::{ScopeCatalog, SetupStatus};
use serde::{Deserialize, Serialize};
use std::fmt;
use tower_http::add_extension::AddExtensionLayer;

use crate::audit::{AuditAction, AuditEvent, AuditResource, AuditResourceType};
use crate::mfa::{PENDING_MFA_TTL_SECS, PrimaryOutcome};
use crate::{ApiError, AppState, middleware::ClientIp};

use super::{
    AuthService, cookies,
    middleware::AuthContext,
    passwords::{DEFAULT_ENTROPY_FLOOR, MAX_PASSWORD_LEN, validate_password},
    service::token_error,
    store::{Amr, AuthMethod, Role, TokenKind, TokenRecord, UserRecord, UserStatus},
    tokens::{self, rand_bytes},
};

const DEFAULT_TOKEN_LIFETIME_SECS: i64 = 7 * 24 * 3600;
const OTP_LIFETIME_MINUTES: i64 = 20;
// The mintable scope vocabulary lives in `authn::store` (single source of
// truth: catalog, aliases, and the `scope_pair` authorization mapping).
// The `authn::scope_contract` test module proves every `require_scope`
// literal the server's handlers enforce is mintable and mapped there, so
// the RFC 9728 `scopes_supported` advertisement (also backed by the
// catalog) stays the exact truth about this resource server.

pub fn auth_router(service: AuthService) -> Router<AppState> {
    Router::new()
        .route("/auth/session", post(login).delete(logout))
        .route("/auth/methods", get(methods))
        .route("/auth/setup-status", get(setup_status))
        .route("/bootstrap", post(bootstrap))
        .route("/users/me/tokens", get(list_tokens).post(create_token))
        .route(
            "/users/{user}/tokens",
            get(fleet_list_tokens)
                .post(fleet_create_token)
                .delete(fleet_delete_all_tokens),
        )
        .route("/users/{user}/tokens/{token}", delete(fleet_delete_token))
        .route("/tokens/config", get(token_config))
        .route("/tokens/{id}", get(get_token).delete(delete_token))
        .route("/tokens/{id}/expire", post(expire_token))
        .route("/users/me/password", put(change_password))
        .route("/auth/otp/request", post(otp_request))
        .route("/auth/otp/change-password", post(otp_change_password))
        .route("/auth/password/validate", post(validate_password_endpoint))
        .route("/auth/scopes", get(list_scopes))
        .layer(AddExtensionLayer::new(service))
        .layer(from_fn(no_store))
}

async fn no_store(request: Request, next: Next) -> Response {
    let mut response = next.run(request).await;
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

#[derive(Deserialize)]
pub struct LoginRequest {
    email: String,
    password: String,
}

#[derive(Serialize)]
pub struct LoginResponse {
    #[serde(skip_serializing_if = "String::is_empty")]
    session_token: String,
    /// True when the password verified but the account must still answer a
    /// second factor (spec 10). The pending session then rides the
    /// `__Host-libredev_mfa` cookie alone and `session_token` is absent from
    /// the body: the pending secret is never written to a JS-readable place.
    #[serde(skip_serializing_if = "is_false")]
    mfa_required: bool,
}

// serde's skip_serializing_if requires fn(&bool), hence the by-reference
// signature clippy's trivially_copy_pass_by_ref flags.
#[allow(clippy::trivially_copy_pass_by_ref)]
const fn is_false(value: &bool) -> bool {
    !*value
}

#[derive(Deserialize)]
pub struct BootstrapRequest {
    email: String,
    username: String,
    password: String,
    #[serde(default)]
    setup_token: Option<String>,
}

#[derive(Serialize)]
pub struct BootstrapResponse {
    user: UserView,
    session_token: String,
}

impl fmt::Debug for LoginRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LoginRequest")
            .field("email", &self.email)
            .field("password", &"<redacted>")
            .finish()
    }
}

impl fmt::Debug for LoginResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LoginResponse")
            .field("session_token", &"<redacted>")
            .field("mfa_required", &self.mfa_required)
            .finish()
    }
}

impl fmt::Debug for BootstrapRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BootstrapRequest")
            .field("email", &self.email)
            .field("username", &self.username)
            .field("password", &"<redacted>")
            .field(
                "setup_token",
                &self.setup_token.as_ref().map(|_| "<redacted>"),
            )
            .finish()
    }
}

impl fmt::Debug for BootstrapResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BootstrapResponse")
            .field("user", &self.user)
            .field("session_token", &"<redacted>")
            .finish()
    }
}

#[derive(Debug, Serialize)]
pub struct UserView {
    id: uuid::Uuid,
    email: String,
    username: String,
    role: Role,
    status: UserStatus,
    created_at: chrono::DateTime<Utc>,
}

impl From<UserRecord> for UserView {
    fn from(user: UserRecord) -> Self {
        Self {
            id: user.id,
            email: user.email,
            username: user.username,
            role: user.role,
            status: user.status,
            created_at: user.created_at,
        }
    }
}

#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Serialize)]
pub struct AuthMethods {
    password: bool,
    oidc: bool,
    /// GitHub relying-party sign-in (`/auth/github/*`). Always serialized;
    /// the field is absent only on servers predating the GitHub sign-in
    /// lane, which clients must treat as false.
    github: bool,
    mfa: bool,
    /// Passkey-only logins apply to enrolled users (spec 10). Reported only
    /// when live so clients can treat the absent field as false.
    #[serde(skip_serializing_if = "is_false")]
    passkey_only_when_enrolled: bool,
    device_flow: bool,
}

/// What login paths this deployment offers. `mfa` reports the truth for the
/// mounted surface (the ceremony routes exist exactly when `state.mfa` is
/// wired), so a pending gate is never promised without a way through it.
/// `password` honors the deployment-wide `disable_password_auth` switch: a
/// disabled deployment reports `false` (no role is exempt), and the login
/// and OTP handlers refuse those credentials with the same posture. The
/// first-run `initial_setup` policy is independent and untouched here.
async fn methods(State(state): State<AppState>, service: AuthService) -> Json<AuthMethods> {
    Json(AuthMethods {
        password: !state.config.disable_password_auth,
        oidc: service.oidc_enabled(),
        // Honest capability: true exactly when the GitHub routes are (or
        // would be) mounted — config present AND settings valid. Separate
        // lane from OIDC; see `github_auth`.
        github: crate::github_auth::sign_in_enabled(&state.config),
        mfa: state.mfa.is_some(),
        passkey_only_when_enrolled: state
            .mfa
            .as_ref()
            .is_some_and(|mfa| mfa.settings().passkey_only_when_enrolled),
        // Honest capability: true only when an external Git provider is
        // actually configured for RFC 8628 device-code linking. This is a
        // separate lane from the OIDC/device-login surface above.
        device_flow: state
            .external_auth
            .as_ref()
            .is_some_and(|service| service.device_flow_enabled()),
    })
}

/// Public read-side view of first-run setup. No credentials or identity
/// records leave the server; the bootstrap handler remains authoritative for
/// token validation and the atomic first-owner claim.
async fn setup_status(service: AuthService) -> Result<Json<SetupStatus>, ApiError> {
    let has_first_user = service.store().count_users().await? != 0;
    let password_enabled = service.inner.initial_setup_password_enabled;
    Ok(Json(SetupStatus {
        has_first_user,
        password_enabled,
        setup_token_required: password_enabled && !has_first_user,
    }))
}

/// `GET /auth/scopes`: public, read-only discovery of the canonical
/// mintable scope catalog — the exact vocabulary
/// [`super::store::MINTABLE_SCOPES`] defines and [`create_pat`] validates
/// against. Aliases and `resource:<uuid>` allow-list entries are excluded
/// (the mint accepts an alias as input but never advertises it, and
/// resource entries are allow-list material, not scope vocabulary), and
/// every entry carries an honest description of the authority it stands
/// for. No credential is consulted and nothing is derived per caller;
/// mint-time catalog validation stays the authority on what is accepted.
async fn list_scopes() -> Json<ScopeCatalog> {
    Json(ScopeCatalog {
        scopes: super::store::scope_catalog(),
    })
}

/// Password login. Beyond the credential check this is where the spec-10
/// login gate lives (the `mfa` module's handoff-4 call sites): the
/// passkey-only refusal and the `--require-mfa` policy run after the first
/// factor succeeded, and a gated login answers `201` with `mfa_required` and
/// a pending session carried only by the `__Host-libredev_mfa` cookie. Users
/// that failed (or never existed) return through the constant
/// `invalid_login` above, so the gate never becomes an enumeration oracle.
/// When the deployment disables password authentication the route refuses
/// every caller — owners included — with [`password_auth_disabled`] before
/// any credential is consulted; `/auth/methods` advertises the posture
/// publicly first, so the refusal adds no oracle.
async fn login(
    State(state): State<AppState>,
    service: AuthService,
    ClientIp(ip): ClientIp,
    Json(body): Json<LoginRequest>,
) -> Result<Response, ApiError> {
    service.check_login(&ip.to_string())?;
    if state.config.disable_password_auth {
        return Err(password_auth_disabled());
    }
    if body.password.len() > MAX_PASSWORD_LEN {
        return Err(invalid_login());
    }
    let user = service.store().find_user_by_email(&body.email).await?;
    let valid = user.as_ref().is_some_and(|user| {
        user.login_type == AuthMethod::Password
            && service
                .passwords()
                .verify(&body.password, &user.hashed_password)
    });
    if user.is_none() {
        let _dummy = service.passwords().verify(&body.password, "");
    }
    if !valid {
        return Err(invalid_login());
    }
    let user = user.ok_or_else(invalid_login)?;
    if user.status == UserStatus::Suspended {
        return Err(ApiError::from(libredev_common::Error::unauthorized(
            "Your account is suspended.",
        )));
    }
    if user.status == UserStatus::Dormant {
        service.store().reactivate_user(user.id).await?;
    }
    // Spec-10 gate (mfa handoff 4): refusals first, then the pending
    // decision. Deployments without the module mounted skip it entirely.
    if let Some(mfa) = state.mfa.as_ref() {
        mfa.password_login_refusal(&user).await?;
        if mfa.primary_outcome(&user, AuthMethod::Password).await? == PrimaryOutcome::Pending {
            let pending = service
                .issue_session(&user, AuthMethod::Password, Amr::PWD, true)
                .await?;
            let mut response = (
                StatusCode::CREATED,
                Json(LoginResponse {
                    session_token: String::new(),
                    mfa_required: true,
                }),
            )
                .into_response();
            append_cookie(
                &mut response,
                &cookies::mfa_cookie(&pending.token, PENDING_MFA_TTL_SECS),
            )?;
            // The pending session mutates state (verify, pending passkey
            // ceremonies), so it rides the same double-submit proof as a
            // full session: a readable CSRF cookie, bounded to the pending
            // lifetime, mirrored in `X-CSRF-Token` by the client.
            if let Some(csrf_token) = pending.csrf_token.as_deref() {
                append_cookie(
                    &mut response,
                    &cookies::csrf_cookie_with_ttl(csrf_token, PENDING_MFA_TTL_SECS),
                )?;
            }
            return Ok(response);
        }
    }
    let issued = service
        .issue_session(&user, AuthMethod::Password, Amr::PWD, false)
        .await?;
    session_response(
        StatusCode::CREATED,
        LoginResponse {
            session_token: issued.token.clone(),
            mfa_required: false,
        },
        &issued.token,
        issued.csrf_token.as_deref(),
    )
}

/// First-run owner bootstrap. This flow is governed exclusively by the
/// separate `initial_setup` policy (password form, setup token, and the
/// atomic first-owner claim). The deployment-wide `disable_password_auth`
/// switch deliberately does NOT reach it: disabling steady-state password
/// sign-in must never strand a deployment that has not been claimed yet.
async fn bootstrap(
    State(state): State<AppState>,
    service: AuthService,
    Json(body): Json<BootstrapRequest>,
) -> Result<Response, ApiError> {
    let _guard = service.inner.bootstrap_lock.lock().await;
    if service.store().count_users().await? != 0 {
        return Err(ApiError::from(libredev_common::Error::conflict(
            "Initial setup is already complete.",
        )));
    }
    if !service.bootstrap_allowed(body.setup_token.as_deref()) {
        return Err(ApiError::from(libredev_common::Error::forbidden(
            "Initial setup credentials were refused.",
        )));
    }
    validate_identity(&body.email, &body.username)?;
    validate_password(&body.password, DEFAULT_ENTROPY_FLOOR)?;
    let hashed = service.passwords().hash(&body.password).map_err(|error| {
        ApiError::from(
            libredev_common::Error::internal("Could not hash password.").with_detail(error),
        )
    })?;
    let user = service
        .store()
        .create_first_owner(&body.email, &body.username, &hashed)
        .await?;
    // The in-memory development assembly has no durable ssh_keys table. A
    // database-backed bootstrap must create the key before issuing a session.
    state.ensure_git_ssh_key(user.id).await?;
    let issued = service
        .issue_session(&user, AuthMethod::Password, Amr::PWD, false)
        .await?;
    session_response(
        StatusCode::CREATED,
        BootstrapResponse {
            user: user.into(),
            session_token: issued.token.clone(),
        },
        &issued.token,
        issued.csrf_token.as_deref(),
    )
}

async fn logout(auth: AuthContext, service: AuthService) -> Result<Response, ApiError> {
    service.store().revoke_token(&auth.token.id).await?;
    let mut response = StatusCode::NO_CONTENT.into_response();
    append_cookie(&mut response, &cookies::clear_session_cookie())?;
    append_cookie(&mut response, &cookies::clear_csrf_cookie())?;
    append_cookie(&mut response, &cookies::clear_mfa_cookie())?;
    Ok(response)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateTokenRequest {
    #[serde(default, alias = "token_name")]
    name: Option<String>,
    #[serde(default)]
    lifetime_ms: Option<i64>,
    #[serde(default)]
    scopes: Vec<String>,
    /// Concrete resource ids the token may reach (Coder `allow_list` parity).
    /// Absent or empty inherits the caller credential's list; a non-empty
    /// list must be covered by the caller's list. Entries arrive as UUID
    /// strings and are validated into the canonical `resource:<uuid>` scope
    /// entries before storage.
    #[serde(default)]
    allowed_resources: Vec<String>,
}

#[derive(Serialize)]
pub struct CreateTokenResponse {
    token: String,
}

impl fmt::Debug for CreateTokenResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CreateTokenResponse")
            .field("token", &"<redacted>")
            .finish()
    }
}

/// Validate the request allow-list into deduplicated resource ids, in order.
/// A malformed entry is a `400` naming it (never a silent narrowing).
pub(crate) fn parse_allowed_resources(raw: &[String]) -> Result<Vec<uuid::Uuid>, ApiError> {
    let mut ids = Vec::new();
    for entry in raw {
        let id = uuid::Uuid::parse_str(entry.trim()).map_err(|_| {
            ApiError::from(
                libredev_common::Error::validation("Invalid allowed resource id.")
                    .with_validation("allowed_resources", entry.clone()),
            )
        })?;
        if !ids.contains(&id) {
            ids.push(id);
        }
    }
    Ok(ids)
}

#[derive(Debug, Serialize)]
pub struct TokenView {
    id: String,
    user_id: uuid::Uuid,
    name: String,
    kind: TokenKind,
    scopes: Vec<String>,
    allowed_resources: Vec<uuid::Uuid>,
    created_at: chrono::DateTime<Utc>,
    expires_at: chrono::DateTime<Utc>,
    last_used_at: Option<chrono::DateTime<Utc>>,
    revoked_at: Option<chrono::DateTime<Utc>>,
    /// Owner name, carried only by the fleet `include_all` listing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    username: Option<String>,
}

impl From<TokenRecord> for TokenView {
    fn from(token: TokenRecord) -> Self {
        let allowed_resources = token.allowed_resources();
        let scopes = token.plain_scopes();
        Self {
            id: token.id,
            user_id: token.user_id,
            name: token.name,
            kind: token.kind,
            scopes,
            allowed_resources,
            created_at: token.created_at,
            expires_at: token.expires_at,
            last_used_at: token.last_used_at,
            revoked_at: token.revoked_at,
            username: None,
        }
    }
}

async fn create_token(
    auth: AuthContext,
    service: AuthService,
    body: Result<Json<CreateTokenRequest>, JsonRejection>,
) -> Result<(StatusCode, Json<CreateTokenResponse>), ApiError> {
    let Json(body) = body.map_err(|_| {
        ApiError::from(libredev_common::Error::validation("Invalid token request."))
    })?;
    auth.require_scope("token:manage")?;
    let (status, response, _) = create_pat(&auth, &service, &body, auth.user.id).await?;
    Ok((status, Json(response)))
}

/// The shared PAT mint path for both the self-service and the fleet routes.
/// Inheritance and intersection run against the calling credential (never
/// the target user): derivation can widen neither scopes, resource
/// allow-lists, nor lifetime beyond what the caller itself holds.
pub(crate) async fn create_pat(
    auth: &AuthContext,
    service: &AuthService,
    body: &CreateTokenRequest,
    owner: uuid::Uuid,
) -> Result<(StatusCode, CreateTokenResponse, String), ApiError> {
    service.check_login(&auth.user.id.to_string())?;
    // Parity with the reference server: an omitted scope list inherits the
    // caller's scopes; an explicit list must stay a subset of them. Either
    // way derivation can never widen authority (checked just below).
    let caller_allowed = auth.token.allowed_resources();
    let parent_all = auth
        .token
        .scopes
        .iter()
        .any(|scope| scope == "libredev:all");
    let requested_allowed = parse_allowed_resources(&body.allowed_resources)?;
    let allowed = if requested_allowed.is_empty() {
        caller_allowed.clone()
    } else {
        if !caller_allowed.is_empty()
            && let Some(outside) = requested_allowed
                .iter()
                .find(|id| !caller_allowed.contains(id))
        {
            return Err(ApiError::from(
                libredev_common::Error::forbidden(
                    "A derived token cannot reach resources outside its parent's allow list.",
                )
                .with_validation("allowed_resources", outside.to_string()),
            ));
        }
        requested_allowed
    };
    let scopes = if body.scopes.is_empty() {
        auth.token.plain_scopes()
    } else {
        canonical_scopes(&body.scopes)?
    };
    // The subset comparison runs on canonical names so a parent still
    // storing a legacy alias (e.g. `audit:read`) can derive the canonical
    // name that alias now mints as — same intended authority, never more.
    let caller_scopes = auth.token.plain_scopes();
    let caller_canonical: Vec<&str> = caller_scopes
        .iter()
        .map(|scope| super::store::canonical_scope(scope))
        .collect();
    if !parent_all
        && scopes
            .iter()
            .any(|scope| !caller_canonical.contains(&scope.as_str()))
    {
        return Err(ApiError::from(libredev_common::Error::forbidden(
            "A derived token cannot exceed its parent scopes.",
        )));
    }
    let maximum = service.token_max_ttl_secs();
    if maximum <= 0 {
        return Err(ApiError::from(libredev_common::Error::validation(
            "Token lifetime policy must be positive.",
        )));
    }
    let requested = match body.lifetime_ms {
        Some(milliseconds) if milliseconds <= 0 => {
            return Err(ApiError::from(libredev_common::Error::validation(
                "Token lifetime must be positive.",
            )));
        }
        Some(milliseconds) => {
            milliseconds.div_euclid(1000) + i64::from(milliseconds.rem_euclid(1000) != 0)
        }
        None => DEFAULT_TOKEN_LIFETIME_SECS.min(maximum),
    };
    if requested > maximum {
        return Err(ApiError::from(
            libredev_common::Error::validation("Token lifetime exceeds the configured maximum.")
                .with_validation("lifetime_ms", "lifetime exceeds token.max_ttl"),
        ));
    }
    let mut lifetime = requested;
    // A constrained parent (missing `libredev:all` or resource allow-listed)
    // cannot mint anything that outlives it; an unrestricted session/owner
    // mint keeps the independent lifetime.
    if !parent_all || !caller_allowed.is_empty() {
        let remaining = (auth.token.expires_at - Utc::now()).num_seconds().max(1);
        lifetime = lifetime.min(remaining);
    }
    let (id, secret, full) = tokens::mint("pat").map_err(token_error)?;
    let hashed_secret = service.tokens().hash_secret(&secret).map_err(token_error)?;
    let name = body
        .name
        .clone()
        .filter(|name| !name.trim().is_empty())
        .unwrap_or_else(|| format!("token-{id}"));
    let mut scopes: Vec<String> = scopes
        .iter()
        .filter(|scope| !scope.starts_with(super::store::RESOURCE_ALLOW_PREFIX))
        .cloned()
        .collect();
    scopes.extend(
        allowed
            .iter()
            .map(|id| super::store::resource_scope_entry(*id)),
    );
    service
        .store()
        .create_token(
            &id,
            super::store::NewToken {
                user_id: owner,
                kind: TokenKind::Pat,
                hashed_secret,
                scopes,
                name,
                lifetime_secs: lifetime,
                absolute_lifetime_secs: None,
                auth_method: AuthMethod::Token,
                amr: Amr::empty(),
                pending_mfa: false,
                csrf_token: None,
            },
        )
        .await?;
    Ok((StatusCode::CREATED, CreateTokenResponse { token: full }, id))
}

async fn list_tokens(
    State(state): State<AppState>,
    auth: AuthContext,
    service: AuthService,
    query: Result<Query<FleetTokensQuery>, QueryRejection>,
) -> Result<Json<Vec<TokenView>>, ApiError> {
    let Query(query) = query.map_err(|_| {
        ApiError::from(libredev_common::Error::validation(
            "Invalid token list query.",
        ))
    })?;
    auth.require_scope("token:manage")?;
    token_page(&state, &auth, &service, "me", query).await
}

async fn get_token(
    State(state): State<AppState>,
    auth: AuthContext,
    service: AuthService,
    Path(id): Path<String>,
) -> Result<Json<TokenView>, ApiError> {
    auth.require_scope("token:manage")?;
    let token = authorized_flat_token(
        &state,
        &auth,
        &service,
        &id,
        crate::authorization::Action::Read,
    )
    .await?;
    Ok(Json(token.into()))
}

async fn delete_token(
    State(state): State<AppState>,
    auth: AuthContext,
    service: AuthService,
    Path(id): Path<String>,
) -> Result<StatusCode, ApiError> {
    auth.require_scope("token:manage")?;
    let token = authorized_flat_token(
        &state,
        &auth,
        &service,
        &id,
        crate::authorization::Action::Delete,
    )
    .await?;
    service.store().revoke_token(&token.id).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn expire_token(
    State(state): State<AppState>,
    auth: AuthContext,
    service: AuthService,
    Path(id): Path<String>,
) -> Result<StatusCode, ApiError> {
    auth.require_scope("token:manage")?;
    // Expiry pins the `update` verb: it is a lifecycle change to a live
    // credential, not a removal. The mutation itself stays the shared soft
    // revoke (`revoked_at` is the audit anchor the expired-key retention
    // sweep deliberately excludes from deletion), so this route keeps the
    // retention lane's semantics untouched — see
    // `reports/flat-token-fleet-authorization.md`.
    let token = authorized_flat_token(
        &state,
        &auth,
        &service,
        &id,
        crate::authorization::Action::Update,
    )
    .await?;
    service.store().revoke_token(&token.id).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Ownership gate for the flat `/tokens/{id}` routes. The flat path names
/// no owner, so the credential row itself picks the principal being acted
/// on: load the token first (unknown ids 404 uniformly), then evaluate the
/// operation's verb through the same fleet path the `{user}`-addressed
/// routes use (`authorize_fleet`). The fleet resource address is the
/// OWNER's user UUID — token ids are 12-character base62 strings, so the
/// `api_token` row pin is the owner, exactly the address the
/// `/users/{user}/tokens` surface answers. `Authorizer::from_context`
/// inside `authorize_fleet` intersects role authority with the calling
/// credential's `authorization_scope()` (plain scopes plus the PAT
/// resource allow-list), so a resource-pinned owner credential can never
/// address a row outside its list, and the old coarse `Role::Owner`
/// shortcut is gone.
///
/// Denial on a FOREIGN row collapses to 404: the flat routes must never
/// confirm the existence of a credential the caller cannot manage (the
/// pre-fix gate hid foreign tokens as 404 for everyone but Owners, and the
/// fix keeps that shape rather than trading it for a leakier 403). The
/// `{user}`-addressed fleet routes keep the canonical 403 because the
/// caller already named the owner there. Own-row denials keep 403; they
/// are reachable only for service-account principals, because human
/// self-service short-circuits inside `authorize_fleet`. That short-circuit
/// is the token surface's deliberate exception to the
/// `read_personal`/`update_personal` lanes: the surface predates them and
/// gates itself through its dedicated `token:manage` credential scope
/// (checked by every flat handler before this gate), which the OpenAPI
/// surface, Rust client, CLI, and web all encode.
async fn authorized_flat_token(
    state: &AppState,
    auth: &AuthContext,
    service: &AuthService,
    id: &str,
    action: crate::authorization::Action,
) -> Result<TokenRecord, ApiError> {
    let token = service
        .store()
        .find_token_by_id(id)
        .await?
        .ok_or_else(|| ApiError::from(libredev_common::Error::not_found()))?;
    authorize_fleet(state, auth, service, token.user_id, action)
        .await
        .map_err(|error| {
            if token.user_id != auth.user.id && error.status() == StatusCode::FORBIDDEN {
                return ApiError::from(libredev_common::Error::not_found());
            }
            error
        })?;
    Ok(token)
}

// --------------------------------------------------------------- fleet admin

/// Query for the fleet token listing. Every filter is opt-in narrowing:
/// absent parameters keep the self-service listing's shape.
#[derive(Debug, Default, Deserialize)]
pub struct FleetTokensQuery {
    /// List the tokens of every user the caller may read instead of only
    /// this user's (Coder `include_all` parity). Requires `read api_token`
    /// authority beyond the caller's own credentials.
    #[serde(default)]
    include_all: Option<bool>,
    /// `false` drops expired tokens from the page (default keeps them).
    #[serde(default)]
    include_expired: Option<bool>,
    /// `false` drops revoked tokens from the page (default keeps them).
    #[serde(default)]
    include_revoked: Option<bool>,
    /// Keep only one credential kind: `pat`, `session`, `provisioner`, or
    /// `oauth_app`.
    #[serde(default)]
    kind: Option<String>,
}

impl FleetTokensQuery {
    fn parse_kind(&self) -> Result<Option<TokenKind>, ApiError> {
        self.kind
            .as_deref()
            .map(|kind| {
                serde_json::from_value::<TokenKind>(serde_json::Value::String(kind.to_owned()))
                    .map_err(|_| {
                        ApiError::from(
                            libredev_common::Error::validation("Invalid token kind filter.")
                                .with_validation("kind", kind.to_owned()),
                        )
                    })
            })
            .transpose()
    }

    fn keeps(
        &self,
        kind: Option<TokenKind>,
        token: &TokenRecord,
        now: chrono::DateTime<Utc>,
    ) -> bool {
        if let Some(kind) = kind
            && token.kind != kind
        {
            return false;
        }
        if self.include_expired == Some(false)
            && token.revoked_at.is_none()
            && token.expires_at <= now
        {
            return false;
        }
        if self.include_revoked == Some(false) && token.revoked_at.is_some() {
            return false;
        }
        true
    }
}

/// Resolves the `{user}` path parameter: `me` (or the caller's own id)
/// targets the caller; otherwise a user id or exact username. Unknown
/// principals get the uniform 404 — other users' existence is revealed only
/// through the RBAC check that follows resolution, never through it.
async fn resolve_token_owner(
    store: &dyn super::store::AuthStore,
    auth: &AuthContext,
    principal: &str,
) -> Result<uuid::Uuid, ApiError> {
    let principal = principal.trim();
    if principal.is_empty() || principal.eq_ignore_ascii_case("me") {
        return Ok(auth.user.id);
    }
    // Existence is resolution only; the RBAC check after it decides access.
    // Soft-deleted users are already invisible here: the durable lookups
    // filter `deleted_at IS NULL`.
    if let Ok(id) = uuid::Uuid::parse_str(principal) {
        if id == auth.user.id {
            return Ok(id);
        }
        if store.find_user_by_id(id).await?.is_some() {
            return Ok(id);
        }
    } else if let Some(user) = store.find_user_by_username(principal).await? {
        return Ok(user.id);
    }
    Err(ApiError::from(libredev_common::Error::not_found()))
}

/// The fleet authority gate. Acting on another user's credentials requires
/// `api_token` authority for that user's row (engine user-scope rules then
/// honor `user:<id>` grants); the caller's own credentials need no RBAC
/// beyond the session itself.
async fn authorize_fleet(
    state: &AppState,
    auth: &AuthContext,
    service: &AuthService,
    owner: uuid::Uuid,
    action: crate::authorization::Action,
) -> Result<(), ApiError> {
    let target = if owner == auth.user.id {
        Some(auth.user.clone())
    } else {
        service.store().find_user_by_id(owner).await?
    };
    if target.is_some_and(|user| user.login_type == AuthMethod::None) {
        let authorizer = crate::authorization::Authorizer::from_context(state, auth).await?;
        return crate::users::require_principal_action(
            state,
            &authorizer,
            owner,
            crate::authorization::resources::API_TOKEN,
            action,
        )
        .await;
    }
    if owner == auth.user.id {
        return Ok(());
    }
    let authorizer = crate::authorization::Authorizer::from_context(state, auth).await?;
    authorizer.require(
        action,
        &crate::authorization::Resource::new(crate::authorization::resources::API_TOKEN)
            .with_id(owner),
    )
}

async fn fleet_list_tokens(
    State(state): State<AppState>,
    auth: AuthContext,
    service: AuthService,
    Path(user): Path<String>,
    query: Result<Query<FleetTokensQuery>, QueryRejection>,
) -> Result<Json<Vec<TokenView>>, ApiError> {
    let Query(query) = query.map_err(|_| {
        ApiError::from(libredev_common::Error::validation(
            "Invalid token list query.",
        ))
    })?;
    auth.require_scope("token:manage")?;
    token_page(&state, &auth, &service, &user, query).await
}

/// Shared listing core: `{user}` resolution, fleet RBAC, filters, and the
/// optional owner stamping of the cross-user page.
async fn token_page(
    state: &AppState,
    auth: &AuthContext,
    service: &AuthService,
    user: &str,
    query: FleetTokensQuery,
) -> Result<Json<Vec<TokenView>>, ApiError> {
    let kind = query.parse_kind()?;
    let store = service.store();
    let owner = resolve_token_owner(store.as_ref(), auth, user).await?;
    // Listing another user's tokens — or the whole fleet — is a read on
    // `api_token`; self-service listing needs no RBAC beyond the session.
    let include_all = query.include_all.unwrap_or(false);
    let fleet_authorizer = if include_all {
        let authorizer = crate::authorization::Authorizer::from_context(state, auth).await?;
        authorizer.require(
            crate::authorization::Action::Read,
            &crate::authorization::Resource::new(crate::authorization::resources::API_TOKEN)
                .in_any_org(),
        )?;
        Some(authorizer)
    } else {
        authorize_fleet(
            state,
            auth,
            service,
            owner,
            crate::authorization::Action::Read,
        )
        .await?;
        None
    };
    let now = Utc::now();
    let rows = if include_all {
        store.list_all_tokens().await?
    } else {
        store.list_tokens_for_user(owner).await?
    };
    let mut views = Vec::new();
    // Owner names only ride the cross-user page (one lookup per distinct
    // owner, bounded by the listing).
    let mut names = std::collections::HashMap::new();
    for token in rows {
        if let Some(authorizer) = fleet_authorizer.as_ref() {
            if let Some(owner) = store.find_user_by_id(token.user_id).await? {
                if owner.login_type == AuthMethod::None {
                    match crate::users::principal_action_allowed(
                        state,
                        authorizer,
                        token.user_id,
                        crate::authorization::resources::API_TOKEN,
                        crate::authorization::Action::Read,
                    )
                    .await
                    {
                        Ok(true) => {}
                        Ok(false) => continue,
                        Err(error) if error.status() == StatusCode::NOT_FOUND => continue,
                        Err(error) => return Err(error),
                    }
                }
            }
        }
        // The default page lists personal credentials: PATs and the
        // `oauth_app` tokens backing OAuth grants (both are user-facing —
        // the Applications settings page revokes grants whose credentials
        // appear here, so hiding them would strand them). Browser sessions
        // and daemon tokens join only when the caller explicitly asks for
        // that kind.
        if query.kind.is_none() && token.kind != TokenKind::Pat && token.kind != TokenKind::OauthApp
        {
            continue;
        }
        if !query.keeps(kind, &token, now) {
            continue;
        }
        let mut view = TokenView::from(token);
        if include_all {
            if !names.contains_key(&view.user_id) {
                let name = store
                    .find_user_by_id(view.user_id)
                    .await?
                    .map(|user| user.username)
                    .unwrap_or_else(|| "deleted".to_owned());
                names.insert(view.user_id, name);
            }
            view.username = names.get(&view.user_id).cloned();
        }
        views.push(view);
    }
    Ok(Json(views))
}

async fn fleet_create_token(
    State(state): State<AppState>,
    auth: AuthContext,
    parts: Parts,
    Path(user): Path<String>,
    service: AuthService,
    body: Result<Json<CreateTokenRequest>, JsonRejection>,
) -> Result<(StatusCode, Json<CreateTokenResponse>), ApiError> {
    let Json(body) = body.map_err(|_| {
        ApiError::from(libredev_common::Error::validation("Invalid token request."))
    })?;
    let owner = resolve_token_owner(service.store().as_ref(), &auth, &user).await?;
    if service
        .store()
        .find_user_by_id(owner)
        .await?
        .is_some_and(|target| {
            target.login_type == AuthMethod::None && target.status == UserStatus::Suspended
        })
    {
        return Err(ApiError::from(libredev_common::Error::forbidden(
            "A disabled service account cannot be issued new API tokens.",
        )));
    }
    auth.require_scope("token:manage")?;
    authorize_fleet(
        &state,
        &auth,
        &service,
        owner,
        crate::authorization::Action::Create,
    )
    .await?;
    let (status, response, token_id) = create_pat(&auth, &service, &body, owner).await?;
    if owner != auth.user.id {
        // Admin mints for another user are audited; the secret never enters
        // the trail — the diff carries only the public token name.
        let event = AuditEvent::from_auth(
            &parts,
            &auth,
            AuditAction::Create,
            AuditResource::new(AuditResourceType::ApiKey, &token_id)
                .with_target(body.name.clone().unwrap_or_default()),
        )
        .with_optional_diff(
            None,
            Some(&serde_json::json!({ "name": body.name.clone().unwrap_or_default() })),
        )
        .with_additional(serde_json::json!({ "owner_user_id": owner }));
        record_fleet_audit(&state, &event).await?;
    }
    Ok((status, Json(response)))
}

async fn fleet_delete_token(
    State(state): State<AppState>,
    auth: AuthContext,
    parts: Parts,
    Path((user, id)): Path<(String, String)>,
    service: AuthService,
) -> Result<StatusCode, ApiError> {
    auth.require_scope("token:manage")?;
    let owner = resolve_token_owner(service.store().as_ref(), &auth, &user).await?;
    let existing = service
        .store()
        .find_token_by_id(&id)
        .await?
        .filter(|token| token.user_id == owner);
    let Some(existing) = existing else {
        return Err(ApiError::from(libredev_common::Error::not_found()));
    };
    authorize_fleet(
        &state,
        &auth,
        &service,
        owner,
        crate::authorization::Action::Delete,
    )
    .await?;
    if existing.revoked_at.is_some() {
        return Ok(StatusCode::NO_CONTENT);
    }
    service.store().revoke_token(&id).await?;
    let event = AuditEvent::from_auth(
        &parts,
        &auth,
        AuditAction::Delete,
        AuditResource::new(AuditResourceType::ApiKey, &id).with_target(existing.name.clone()),
    )
    .with_optional_diff(Some(&serde_json::json!({ "name": existing.name })), None)
    .with_additional(serde_json::json!({
        "owner_user_id": owner,
        "scopes": existing.plain_scopes(),
        "allowed_resources": existing.allowed_resources(),
    }));
    record_fleet_audit(&state, &event).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn fleet_delete_all_tokens(
    State(state): State<AppState>,
    auth: AuthContext,
    parts: Parts,
    Path(user): Path<String>,
    service: AuthService,
) -> Result<StatusCode, ApiError> {
    auth.require_scope("token:manage")?;
    let owner = resolve_token_owner(service.store().as_ref(), &auth, &user).await?;
    // Offboarding-style revocation is the strongest mutation: `delete` on the
    // user's `api_token` rows.
    authorize_fleet(
        &state,
        &auth,
        &service,
        owner,
        crate::authorization::Action::Delete,
    )
    .await?;
    // Snapshot the names before the sweep so the audit trail records what
    // was revoked (revoked rows are otherwise unrecoverable by target).
    let names: Vec<String> = service
        .store()
        .list_tokens_for_user(owner)
        .await?
        .into_iter()
        .filter(|token| token.kind == TokenKind::Pat && token.revoked_at.is_none())
        .map(|token| token.name)
        .collect();
    let revoked = service.store().revoke_all_for_user(owner).await?;
    let event = AuditEvent::from_auth(
        &parts,
        &auth,
        AuditAction::Delete,
        AuditResource::new(AuditResourceType::ApiKey, owner.to_string())
            .with_target(format!("all-tokens:{owner}")),
    )
    .with_additional(serde_json::json!({
        "owner_user_id": owner,
        "revoked_count": revoked,
        "names": names,
    }));
    record_fleet_audit(&state, &event).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// The token lifetime policy the create forms enforce: `max_token_lifetime_ms`
/// is the ceiling `create_pat` applies to `lifetime_ms`, and
/// `default_token_lifetime_ms` is what a create with no `lifetime_ms` gets.
/// Read-side surface (any session; exposes no secrets).
async fn token_config(
    auth: AuthContext,
    service: AuthService,
) -> Result<Json<serde_json::Value>, ApiError> {
    let _ = &auth;
    Ok(Json(serde_json::json!({
        "default_token_lifetime_ms": DEFAULT_TOKEN_LIFETIME_SECS * 1_000,
        "max_token_lifetime_ms": service.token_max_ttl_secs().saturating_mul(1_000),
    })))
}

async fn record_fleet_audit(state: &AppState, event: &AuditEvent) -> Result<(), ApiError> {
    state.audit.record(event).await.map_err(|error| {
        ApiError::from(libredev_common::Error::internal_detail(
            "Token audit write failed.",
            error,
        ))
    })
}

#[derive(Debug, Deserialize)]
pub struct OtpRequest {
    email: String,
}

/// Resolve a recovery address and re-read the account by id before using its
/// OTP state. The durable helpers below repeat this check inside their write
/// transactions; the second read also keeps memory-only assemblies honest if
/// an account projection changes between the two lookups.
async fn recovery_user_for_email(
    service: &AuthService,
    email: &str,
) -> Result<Option<UserRecord>, ApiError> {
    let Some(user) = service.store().find_user_by_email(email).await? else {
        return Ok(None);
    };
    let current = service.store().find_user_by_id(user.id).await?;
    Ok(current.filter(|current| {
        current
            .email
            .trim()
            .eq_ignore_ascii_case(email.trim())
    }))
}

/// Request an emailed one-time passcode for password recovery. Recovery
/// replaces a forgotten password, so it is a password path: the
/// `disable_password_auth` switch refuses the request before any account
/// lookup, and the redemption route stays closed in lockstep.
async fn otp_request(
    State(state): State<AppState>,
    service: AuthService,
    ClientIp(ip): ClientIp,
    Json(body): Json<OtpRequest>,
) -> Result<StatusCode, ApiError> {
    service.check_otp_request(&ip.to_string())?;
    if state.config.disable_password_auth {
        return Err(password_auth_disabled());
    }
    let code = numeric_code()?;
    let hashed = service.passwords().hash(&code).map_err(|error| {
        ApiError::from(
            libredev_common::Error::internal("Could not hash one-time passcode.")
                .with_detail(error),
        )
    })?;
    if let Some(user) = recovery_user_for_email(&service, &body.email).await?
        && user.login_type != AuthMethod::None
    {
        let expires_at = Utc::now() + ChronoDuration::minutes(OTP_LIFETIME_MINUTES);
        let stored = if super::account_credentials::has_durable_store(&service) {
            match state.db.as_ref() {
                Some(pool) => super::account_credentials::set_password_otp_for_current_email(
                    pool,
                    user.id,
                    &body.email,
                    &hashed,
                    expires_at,
                )
                .await
                .map(|_| ()),
                None => Err(super::store::StoreError::Internal(
                    "durable recovery store has no database pool".to_owned(),
                )),
            }
        } else {
            service
                .store()
                .set_one_time_passcode(user.id, &hashed, expires_at)
                .await
        };
        if let Err(error) = stored {
            tracing::warn!(%error, "Could not store one-time passcode.");
        }
    }
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
pub struct OtpChangeRequest {
    email: String,
    otp: String,
    password: String,
}

impl fmt::Debug for OtpChangeRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OtpChangeRequest")
            .field("email", &self.email)
            .field("otp", &"<redacted>")
            .field("password", &"<redacted>")
            .finish()
    }
}

/// Redeem an emailed one-time passcode to set a new password. This is a
/// password-based recovery path, so the `disable_password_auth` switch
/// refuses it together with [`otp_request`]; administrators retain the
/// RBAC-gated `PUT /users/{user}/password` reset as break-glass credential
/// management (see `users::users_handlers::change_password`).
async fn otp_change_password(
    State(state): State<AppState>,
    service: AuthService,
    ClientIp(ip): ClientIp,
    Json(body): Json<OtpChangeRequest>,
) -> Result<StatusCode, ApiError> {
    service.check_otp_verification(&ip.to_string())?;
    if state.config.disable_password_auth {
        return Err(password_auth_disabled());
    }
    let password_validation = validate_password(&body.password, DEFAULT_ENTROPY_FLOOR);
    let user = recovery_user_for_email(&service, &body.email).await?;
    let expected_hashed_otp = user
        .as_ref()
        .and_then(|user| user.hashed_otp.clone())
        .unwrap_or_default();
    let otp_valid = service.passwords().verify(&body.otp, &expected_hashed_otp);
    let hashed_password = if password_validation.is_ok() {
        Some(service.passwords().hash(&body.password).map_err(|error| {
            ApiError::from(
                libredev_common::Error::internal("Could not hash password.").with_detail(error),
            )
        })?)
    } else {
        None
    };
    if let Err(error) = password_validation {
        return Err(ApiError::from(error));
    }
    let now = Utc::now();
    let valid = otp_valid
        && user
            .as_ref()
            .is_some_and(|user| user.login_type != AuthMethod::None)
        && user
            .as_ref()
            .is_some_and(|user| user.otp_expires_at.is_some_and(|expiry| expiry > now));
    if !valid {
        return Err(invalid_otp());
    }
    let user = user.ok_or_else(invalid_otp)?;
    let redeemed = if super::account_credentials::has_durable_store(&service) {
        match state.db.as_ref() {
            Some(pool) => {
                super::account_credentials::consume_password_otp_for_current_email(
                    pool,
                    user.id,
                    &expected_hashed_otp,
                    hashed_password.as_deref().unwrap_or(""),
                    now,
                    &body.email,
                )
                .await?
            }
            None => false,
        }
    } else {
        // Keep the memory-only development path, but repeat the current-email
        // check immediately before its non-transactional consume operation.
        let current = recovery_user_for_email(&service, &body.email).await?;
        if current.as_ref().is_none_or(|current| current.id != user.id) {
            false
        } else {
            service
                .store()
                .consume_one_time_passcode(
                    user.id,
                    &expected_hashed_otp,
                    hashed_password.as_deref().unwrap_or(""),
                    now,
                )
                .await?
        }
    };
    if !redeemed {
        return Err(invalid_otp());
    }
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
pub struct ChangePasswordRequest {
    old_password: String,
    new_password: String,
}

impl fmt::Debug for ChangePasswordRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ChangePasswordRequest")
            .field("old_password", &"<redacted>")
            .field("new_password", &"<redacted>")
            .finish()
    }
}

/// Change one's own password from a live session. Authentication already
/// happened through whatever credential minted the session, and proving the
/// old password is credential management, not a sign-in path, so the
/// `disable_password_auth` switch (a sign-in kill switch) deliberately
/// leaves this route available — the authenticated analogue of the admin
/// reset break-glass in `users::users_handlers::change_password`.
async fn change_password(
    auth: AuthContext,
    service: AuthService,
    Json(body): Json<ChangePasswordRequest>,
) -> Result<Response, ApiError> {
    if auth.user.login_type == AuthMethod::None {
        return Err(invalid_login());
    }
    if !service
        .passwords()
        .verify(&body.old_password, &auth.user.hashed_password)
    {
        return Err(invalid_login());
    }
    validate_password(&body.new_password, DEFAULT_ENTROPY_FLOOR)?;
    replace_password(&service, &auth.user, &body.new_password).await?;
    let mut response = StatusCode::NO_CONTENT.into_response();
    append_cookie(&mut response, &cookies::clear_session_cookie())?;
    append_cookie(&mut response, &cookies::clear_csrf_cookie())?;
    Ok(response)
}

async fn replace_password(
    service: &AuthService,
    user: &UserRecord,
    password: &str,
) -> Result<(), ApiError> {
    let hashed = service.passwords().hash(password).map_err(|error| {
        ApiError::from(
            libredev_common::Error::internal("Could not hash password.").with_detail(error),
        )
    })?;
    service.store().set_password(user.id, &hashed).await?;
    service.store().revoke_all_for_user(user.id).await?;
    Ok(())
}

#[derive(Deserialize)]
pub struct ValidatePasswordRequest {
    password: String,
}

impl fmt::Debug for ValidatePasswordRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ValidatePasswordRequest")
            .field("password", &"<redacted>")
            .finish()
    }
}

#[derive(Debug, Serialize)]
pub struct ValidatePasswordResponse {
    valid: bool,
}

async fn validate_password_endpoint(
    Json(body): Json<ValidatePasswordRequest>,
) -> Json<ValidatePasswordResponse> {
    Json(ValidatePasswordResponse {
        valid: validate_password(&body.password, DEFAULT_ENTROPY_FLOOR).is_ok(),
    })
}

fn validate_identity(email: &str, username: &str) -> Result<(), ApiError> {
    let email = email.trim();
    let username = username.trim();
    if email.len() > 320 || !email.contains('@') || email.starts_with('@') || email.ends_with('@') {
        return Err(ApiError::from(
            libredev_common::Error::validation("Invalid email.")
                .with_validation("email", "enter a valid email address"),
        ));
    }
    if username.is_empty()
        || username.len() > 64
        || !username
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
    {
        return Err(ApiError::from(
            libredev_common::Error::validation("Invalid username.").with_validation(
                "username",
                "use 1-64 letters, digits, dashes, or underscores",
            ),
        ));
    }
    Ok(())
}

/// Validate requested scope names against the central catalog, resolving
/// [`super::store::SCOPE_ALIASES`] first: a request naming a legacy alias
/// stores the canonical name (deliberate migration-on-write; see
/// [`super::store::canonical_scope`]). Unknown names stay a `400` naming
/// the offender — derivation never accepts a name it cannot map.
fn canonical_scopes(requested: &[String]) -> Result<Vec<String>, ApiError> {
    let mut scopes: Vec<String> = Vec::new();
    for scope in requested {
        let canonical = super::store::canonical_scope(scope);
        if !super::store::MINTABLE_SCOPES.contains(&canonical) {
            return Err(ApiError::from(
                libredev_common::Error::validation("Unknown token scope.")
                    .with_validation("scopes", scope),
            ));
        }
        if !scopes.iter().any(|stored| stored == canonical) {
            scopes.push(canonical.to_owned());
        }
    }
    Ok(scopes)
}

fn numeric_code() -> Result<String, ApiError> {
    let mut bytes = [0u8; 4];
    rand_bytes(&mut bytes).map_err(token_error)?;
    Ok(format!("{:06}", u32::from_be_bytes(bytes) % 1_000_000))
}

fn invalid_login() -> ApiError {
    ApiError::from(libredev_common::Error::unauthorized(
        "Incorrect email or password.",
    ))
}

/// The deployment-wide password kill switch (`disable_password_auth`, owned
/// by the configuration-root lane) refuses the credential path with a
/// stable, honest 403. `/auth/methods` publishes the posture up front, so
/// the refusal is never an enumeration oracle; no role is exempt — owners
/// included — and the separate first-run `initial_setup` bootstrap policy
/// deliberately stays independent of this switch.
fn password_auth_disabled() -> ApiError {
    ApiError::from(libredev_common::Error::forbidden(
        "Password authentication is disabled by the deployment administrator.",
    ))
}

fn invalid_otp() -> ApiError {
    ApiError::from(libredev_common::Error::unauthorized(
        "Incorrect email or one-time passcode.",
    ))
}

fn session_response<T: Serialize>(
    status: StatusCode,
    body: T,
    session_token: &str,
    csrf_token: Option<&str>,
) -> Result<Response, ApiError> {
    let mut response = (status, Json(body)).into_response();
    append_cookie(&mut response, &cookies::session_cookie(session_token))?;
    if let Some(csrf_token) = csrf_token {
        append_cookie(&mut response, &cookies::csrf_cookie(csrf_token))?;
    }
    Ok(response)
}

fn append_cookie(response: &mut Response, value: &str) -> Result<(), ApiError> {
    let value = HeaderValue::from_str(value).map_err(|error| {
        ApiError::from(
            libredev_common::Error::internal("Could not construct cookie.").with_detail(error),
        )
    })?;
    response.headers_mut().append(header::SET_COOKIE, value);
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use axum::{body::Body, http::Method};
    use serde_json::{Value, json};
    use tower::ServiceExt;

    use super::*;
    use crate::audit::AuditStore;
    use crate::{
        authn::{
            InMemoryAuthStore,
            passwords::{Argon2Params, PasswordHasher},
            store::AuthStore,
            tokens::TokenHasher,
        },
        middleware::csrf::csrf_guard,
    };

    const PASSWORD: &str = "CorrectHorseBatteryStaple!";
    const NEW_PASSWORD: &str = "NewCorrectHorseBatteryStaple!";
    const SETUP_TOKEN: &str = "unit-test-setup-token";

    fn test_app() -> Router {
        // Decision C11: bootstrap always requires the applicable token, so
        // the default fixture configures one (the way an operator-managed
        // deployment would) and `bootstrap_body` presents it.
        let mut config = libredev_config::Deployment::default();
        config.initial_setup.setup_token = Some(libredev_config::SecretString::new(SETUP_TOKEN));
        let service = AuthService::with_hashers(
            Arc::new(InMemoryAuthStore::new()),
            &config,
            PasswordHasher::new(Argon2Params::test_default()),
            TokenHasher::test_default(),
        );
        let state = AppState::new(config);
        mount(state, service)
    }

    /// App with an explicitly chosen token posture: `generated` models the
    /// one-time token boot printed to stderr (plaintext in, digest stored).
    fn token_posture_app(generated: Option<&str>, setup_token: Option<&str>) -> Router {
        let mut config = libredev_config::Deployment::default();
        config.initial_setup.setup_token = setup_token.map(libredev_config::SecretString::new);
        let service = AuthService::with_generated_setup_token(
            Arc::new(InMemoryAuthStore::new()),
            &config,
            PasswordHasher::new(Argon2Params::test_default()),
            TokenHasher::test_default(),
            generated,
        );
        let state = AppState::new(config);
        mount(state, service)
    }

    fn store_app(store: Arc<InMemoryAuthStore>, config: libredev_config::Deployment) -> Router {
        let service = AuthService::with_hashers(
            store,
            &config,
            PasswordHasher::new(Argon2Params::test_default()),
            TokenHasher::test_default(),
        );
        let state = AppState::new(config);
        mount(state, service)
    }

    fn mount(state: AppState, service: AuthService) -> Router {
        Router::new()
            .nest(
                "/api/v1",
                crate::router::api_router_with_auth(&state, service),
            )
            .layer(from_fn(csrf_guard))
            .with_state(state)
    }

    async fn send(
        app: &Router,
        method: Method,
        uri: &str,
        body: Value,
        headers: &[(&str, &str)],
    ) -> Response {
        let mut builder = Request::builder()
            .method(method)
            .uri(uri)
            .header(header::CONTENT_TYPE, "application/json");
        for (name, value) in headers {
            builder = builder.header(*name, *value);
        }
        let request = builder.body(Body::from(body.to_string())).expect("request");
        app.clone().oneshot(request).await.expect("response")
    }

    async fn body_json(response: Response) -> Value {
        let bytes = axum::body::to_bytes(response.into_body(), 64 * 1024)
            .await
            .expect("body");
        serde_json::from_slice(&bytes).expect("json")
    }

    fn cookie_pairs(response: &Response) -> Vec<String> {
        response
            .headers()
            .get_all(header::SET_COOKIE)
            .iter()
            .filter_map(|value| value.to_str().ok())
            .filter_map(|value| value.split(';').next())
            .map(str::to_owned)
            .collect()
    }

    fn cookie<'a>(cookies: &'a [String], name: &str) -> &'a str {
        cookies
            .iter()
            .find(|cookie| cookie.starts_with(&format!("{name}=")))
            .map_or("", String::as_str)
    }

    fn cookie_value(pair: &str) -> &str {
        pair.split_once('=').map_or("", |(_, value)| value)
    }

    fn bootstrap_body() -> Value {
        json!({
            "email": "owner@example.com",
            "username": "owner",
            "password": PASSWORD,
            "setup_token": SETUP_TOKEN,
        })
    }

    #[test]
    fn handler_credential_dtos_redact_debug() {
        const SECRET: &str = "handler-credential-marker";
        let user = UserView {
            id: uuid::Uuid::nil(),
            email: "owner@example.com".to_owned(),
            username: "owner".to_owned(),
            role: Role::Owner,
            status: UserStatus::Active,
            created_at: Utc::now(),
        };
        let cases = vec![
            format!(
                "{:?}",
                LoginRequest {
                    email: "owner@example.com".to_owned(),
                    password: SECRET.to_owned(),
                }
            ),
            format!(
                "{:?}",
                LoginResponse {
                    session_token: SECRET.to_owned(),
                    mfa_required: false,
                }
            ),
            format!(
                "{:?}",
                BootstrapRequest {
                    email: "owner@example.com".to_owned(),
                    username: "owner".to_owned(),
                    password: SECRET.to_owned(),
                    setup_token: Some(SECRET.to_owned()),
                }
            ),
            format!(
                "{:?}",
                BootstrapResponse {
                    user,
                    session_token: SECRET.to_owned(),
                }
            ),
            format!(
                "{:?}",
                CreateTokenResponse {
                    token: SECRET.to_owned(),
                }
            ),
            format!(
                "{:?}",
                OtpChangeRequest {
                    email: "owner@example.com".to_owned(),
                    otp: SECRET.to_owned(),
                    password: SECRET.to_owned(),
                }
            ),
            format!(
                "{:?}",
                ChangePasswordRequest {
                    old_password: SECRET.to_owned(),
                    new_password: SECRET.to_owned(),
                }
            ),
            format!(
                "{:?}",
                ValidatePasswordRequest {
                    password: SECRET.to_owned(),
                }
            ),
        ];
        for debug in cases {
            assert!(debug.contains("<redacted>"), "missing redaction: {debug}");
            assert!(
                !debug.contains(SECRET),
                "Debug leaked a credential: {debug}"
            );
        }
    }

    #[allow(clippy::too_many_lines)]
    #[tokio::test]
    async fn session_token_csrf_logout_and_password_revocation_flow() {
        let app = test_app();
        let response = send(
            &app,
            Method::POST,
            "/api/v1/bootstrap",
            bootstrap_body(),
            &[],
        )
        .await;
        assert_eq!(response.status(), StatusCode::CREATED);
        assert_eq!(
            response.headers().get(header::CACHE_CONTROL).unwrap(),
            "no-store"
        );
        let cookies = cookie_pairs(&response);
        let session = cookie(&cookies, "__Host-libredev_session_token").to_owned();
        let csrf = cookie(&cookies, "libredev_csrf").to_owned();
        assert!(session.starts_with("__Host-libredev_session_token=ldv_at_"));
        assert_ne!(csrf, "");
        let bootstrap = body_json(response).await;
        assert!(
            bootstrap["session_token"]
                .as_str()
                .unwrap()
                .starts_with("ldv_at_")
        );
        let cookie_header = format!("{session}; {csrf}");
        let csrf_header = ("x-csrf-token", cookie_value(&csrf));

        let response = send(
            &app,
            Method::POST,
            "/api/v1/bootstrap",
            bootstrap_body(),
            &[],
        )
        .await;
        assert_eq!(response.status(), StatusCode::CONFLICT);

        let response = send(
            &app,
            Method::GET,
            "/api/v1/users/me/tokens",
            Value::Null,
            &[("cookie", &session)],
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(body_json(response).await, json!([]));

        let create = json!({
            "name": "automation",
            "lifetime_ms": 3_600_000,
            "scopes": ["token:manage"],
        });
        let response = send(
            &app,
            Method::POST,
            "/api/v1/users/me/tokens",
            create.clone(),
            &[("cookie", &cookie_header)],
        )
        .await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);

        let response = send(
            &app,
            Method::POST,
            "/api/v1/users/me/tokens",
            create.clone(),
            &[
                ("cookie", &cookie_header),
                ("sec-fetch-site", "cross-site"),
                csrf_header,
            ],
        )
        .await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);

        let response = send(
            &app,
            Method::POST,
            "/api/v1/users/me/tokens",
            create,
            &[("cookie", &cookie_header), csrf_header],
        )
        .await;
        assert_eq!(response.status(), StatusCode::CREATED);
        let created = body_json(response).await;
        let pat = created["token"].as_str().unwrap().to_owned();
        assert!(pat.starts_with("ldv_pat_"));
        let bearer = format!("Bearer {pat}");

        let response = send(
            &app,
            Method::GET,
            "/api/v1/users/me/tokens",
            Value::Null,
            &[("authorization", &bearer)],
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let listed = body_json(response).await;
        assert_eq!(listed.as_array().unwrap().len(), 1);
        assert!(listed[0].get("hashed_secret").is_none());
        assert!(listed[0].get("csrf_token").is_none());

        let response = send(
            &app,
            Method::DELETE,
            "/api/v1/auth/session",
            Value::Null,
            &[("cookie", &cookie_header), csrf_header],
        )
        .await;
        assert_eq!(response.status(), StatusCode::NO_CONTENT);

        let response = send(
            &app,
            Method::GET,
            "/api/v1/users/me/tokens",
            Value::Null,
            &[("cookie", &session)],
        )
        .await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

        let login = json!({"email": "owner@example.com", "password": PASSWORD});
        let response = send(&app, Method::POST, "/api/v1/auth/session", login, &[]).await;
        assert_eq!(response.status(), StatusCode::CREATED);
        let cookies = cookie_pairs(&response);
        let session = cookie(&cookies, "__Host-libredev_session_token").to_owned();
        let csrf = cookie(&cookies, "libredev_csrf").to_owned();
        let cookie_header = format!("{session}; {csrf}");
        let csrf_header = ("x-csrf-token", cookie_value(&csrf));

        let response = send(
            &app,
            Method::PUT,
            "/api/v1/users/me/password",
            json!({"old_password": PASSWORD, "new_password": NEW_PASSWORD}),
            &[("cookie", &cookie_header), csrf_header],
        )
        .await;
        assert_eq!(response.status(), StatusCode::NO_CONTENT);

        let response = send(
            &app,
            Method::GET,
            "/api/v1/users/me/tokens",
            Value::Null,
            &[("cookie", &session)],
        )
        .await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

        let response = send(
            &app,
            Method::POST,
            "/api/v1/auth/session",
            json!({"email": "owner@example.com", "password": PASSWORD}),
            &[],
        )
        .await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

        let response = send(
            &app,
            Method::POST,
            "/api/v1/auth/session",
            json!({"email": "owner@example.com", "password": NEW_PASSWORD}),
            &[],
        )
        .await;
        assert_eq!(response.status(), StatusCode::CREATED);
    }

    #[tokio::test]
    async fn bearer_scope_mismatch_is_enforced() {
        let app = test_app();
        let response = send(
            &app,
            Method::POST,
            "/api/v1/bootstrap",
            bootstrap_body(),
            &[],
        )
        .await;
        let cookies = cookie_pairs(&response);
        let session = cookie(&cookies, "__Host-libredev_session_token").to_owned();
        let csrf = cookie(&cookies, "libredev_csrf").to_owned();
        let cookie_header = format!("{session}; {csrf}");
        let csrf_header = ("x-csrf-token", cookie_value(&csrf));
        let response = send(
            &app,
            Method::POST,
            "/api/v1/users/me/tokens",
            json!({"scopes": ["read"]}),
            &[("cookie", &cookie_header), csrf_header],
        )
        .await;
        let created = body_json(response).await;
        let bearer = format!("Bearer {}", created["token"].as_str().unwrap());
        let response = send(
            &app,
            Method::GET,
            "/api/v1/users/me/tokens",
            Value::Null,
            &[("authorization", &bearer)],
        )
        .await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn setup_status_tracks_system_and_real_users_and_preserves_bootstrap_refusal() {
        let store = Arc::new(InMemoryAuthStore::new());
        let mut config = libredev_config::Deployment::default();
        config.initial_setup.setup_token = Some(libredev_config::SecretString::new(SETUP_TOKEN));
        let app = store_app(store.clone(), config);

        let response = send(
            &app,
            Method::GET,
            "/api/v1/auth/setup-status",
            Value::Null,
            &[],
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers().get(header::CACHE_CONTROL).unwrap(),
            "no-store"
        );
        assert_eq!(
            body_json(response).await,
            json!({
                "has_first_user": false,
                "password_enabled": true,
                "setup_token_required": true,
            })
        );

        store
            .create_system_user(
                uuid::Uuid::now_v7(),
                "seeded-system",
                Role::Member,
                UserStatus::Dormant,
            )
            .await
            .expect("system actor");
        let response = send(
            &app,
            Method::GET,
            "/api/v1/auth/setup-status",
            Value::Null,
            &[],
        )
        .await;
        assert_eq!(
            body_json(response).await,
            json!({
                "has_first_user": false,
                "password_enabled": true,
                "setup_token_required": true,
            }),
            "only system actors do not complete first-user setup"
        );

        let response = send(
            &app,
            Method::POST,
            "/api/v1/bootstrap",
            bootstrap_body(),
            &[],
        )
        .await;
        assert_eq!(response.status(), StatusCode::CREATED);

        let response = send(
            &app,
            Method::GET,
            "/api/v1/auth/setup-status",
            Value::Null,
            &[],
        )
        .await;
        assert_eq!(
            body_json(response).await,
            json!({
                "has_first_user": true,
                "password_enabled": true,
                "setup_token_required": false,
            })
        );

        let replay = send(
            &app,
            Method::POST,
            "/api/v1/bootstrap",
            bootstrap_body(),
            &[],
        )
        .await;
        assert_eq!(replay.status(), StatusCode::CONFLICT);
    }

    #[tokio::test]
    async fn setup_status_honors_disabled_password_setup() {
        let store = Arc::new(InMemoryAuthStore::new());
        let mut config = libredev_config::Deployment::default();
        config.initial_setup.password_enabled = false;
        config.initial_setup.setup_token = Some(libredev_config::SecretString::new(SETUP_TOKEN));
        let app = store_app(store, config);

        let response = send(
            &app,
            Method::GET,
            "/api/v1/auth/setup-status",
            Value::Null,
            &[],
        )
        .await;
        assert_eq!(
            body_json(response).await,
            json!({
                "has_first_user": false,
                "password_enabled": false,
                "setup_token_required": false,
            })
        );

        let response = send(
            &app,
            Method::POST,
            "/api/v1/bootstrap",
            bootstrap_body(),
            &[],
        )
        .await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn setup_status_keeps_the_token_gate_when_no_token_is_configured() {
        let store = Arc::new(InMemoryAuthStore::new());
        let app = store_app(store, libredev_config::Deployment::default());
        let response = send(
            &app,
            Method::GET,
            "/api/v1/auth/setup-status",
            Value::Null,
            &[],
        )
        .await;
        assert_eq!(
            body_json(response).await,
            json!({
                "has_first_user": false,
                "password_enabled": true,
                "setup_token_required": true,
            })
        );

        // The status projection never weakens decision C11: with neither a
        // configured nor generated applicable token, bootstrap still refuses.
        let response = send(
            &app,
            Method::POST,
            "/api/v1/bootstrap",
            bare_bootstrap_body(),
            &[],
        )
        .await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }

    fn bare_bootstrap_body() -> Value {
        json!({
            "email": "owner@example.com",
            "username": "owner",
            "password": PASSWORD,
        })
    }

    #[tokio::test]
    async fn tokenless_bootstrap_is_refused_when_no_token_exists() {
        // Decision C11 replaced the bare state-gated posture: with neither a
        // configured token nor a generated one-time token, bootstrap is a
        // 403 no matter what (or what looks like a token) is presented.
        let app = token_posture_app(None, None);
        let response = send(
            &app,
            Method::POST,
            "/api/v1/bootstrap",
            bare_bootstrap_body(),
            &[],
        )
        .await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);

        let guessed = json!({
            "email": "owner@example.com",
            "username": "owner",
            "password": PASSWORD,
            "setup_token": "guessed-one-time-token",
        });
        let response = send(&app, Method::POST, "/api/v1/bootstrap", guessed, &[]).await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn bootstrap_accepts_the_generated_one_time_token() {
        // The acceptance path for the token boot prints to stderr: the
        // handler validates against the in-process digest. Missing and
        // wrong answers are 403; the generated value creates the owner;
        // once accounts exist the attempt is 409 (consumption point).
        const GENERATED: &str = "generated-one-time-token-value";
        let app = token_posture_app(Some(GENERATED), None);

        let response = send(
            &app,
            Method::POST,
            "/api/v1/bootstrap",
            bare_bootstrap_body(),
            &[],
        )
        .await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);

        let wrong = json!({
            "email": "owner@example.com",
            "username": "owner",
            "password": PASSWORD,
            "setup_token": "not-the-generated-token",
        });
        let response = send(&app, Method::POST, "/api/v1/bootstrap", wrong, &[]).await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);

        let accepted = json!({
            "email": "owner@example.com",
            "username": "owner",
            "password": PASSWORD,
            "setup_token": GENERATED,
        });
        let response = send(&app, Method::POST, "/api/v1/bootstrap", accepted, &[]).await;
        assert_eq!(response.status(), StatusCode::CREATED);

        let replay = json!({
            "email": "second@example.com",
            "username": "second",
            "password": PASSWORD,
            "setup_token": GENERATED,
        });
        let response = send(&app, Method::POST, "/api/v1/bootstrap", replay, &[]).await;
        assert_eq!(response.status(), StatusCode::CONFLICT);
    }

    #[tokio::test]
    async fn configured_token_wins_over_a_generated_one() {
        // Boot never mints when a token is configured; if both exist the
        // configured value governs (operator parity), and the generated
        // plaintext must not sneak through.
        let app = token_posture_app(Some("generated-side-channel"), Some(SETUP_TOKEN));
        let smuggled = json!({
            "email": "owner@example.com",
            "username": "owner",
            "password": PASSWORD,
            "setup_token": "generated-side-channel",
        });
        let response = send(&app, Method::POST, "/api/v1/bootstrap", smuggled, &[]).await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        let response = send(
            &app,
            Method::POST,
            "/api/v1/bootstrap",
            bootstrap_body(),
            &[],
        )
        .await;
        assert_eq!(response.status(), StatusCode::CREATED);
    }
    // ------------------------------------------------- allow-lists & fleet

    struct Fleet {
        app: Router,
        state: AppState,
        store: Arc<InMemoryAuthStore>,
        service: AuthService,
        audit: Arc<crate::audit::InMemoryStore>,
        owner: UserRecord,
        member: UserRecord,
    }

    async fn fleet_fixture() -> Fleet {
        let mut config = libredev_config::Deployment::default();
        config.initial_setup.setup_token = Some(libredev_config::SecretString::new(SETUP_TOKEN));
        let store = Arc::new(InMemoryAuthStore::new());
        let service = AuthService::with_hashers(
            store.clone(),
            &config,
            PasswordHasher::new(Argon2Params::test_default()),
            TokenHasher::test_default(),
        );
        let audit = Arc::new(crate::audit::InMemoryStore::new());
        let state = AppState::new(config.clone())
            .with_audit(Arc::new(crate::audit::AuditRecorder::new(audit.clone())));
        let app = mount(state.clone(), service.clone());
        let owner = store
            .create_user("owner-fleet@example.com", "ownerf", "pw", Role::Owner)
            .await
            .expect("owner");
        let member = store
            .create_user("member-fleet@example.com", "memberf", "pw", Role::Member)
            .await
            .expect("member");
        Fleet {
            app,
            state,
            store,
            service,
            audit,
            owner,
            member,
        }
    }

    async fn mint_pat(fixture: &Fleet, user: &UserRecord, scopes: &[&str]) -> String {
        let (id, secret, full) = tokens::mint("pat").expect("mint");
        let hashed = fixture.service.tokens().hash_secret(&secret).expect("hash");
        fixture
            .store
            .create_token(
                &id,
                super::super::store::NewToken {
                    user_id: user.id,
                    kind: TokenKind::Pat,
                    hashed_secret: hashed,
                    scopes: scopes.iter().map(|scope| (*scope).to_owned()).collect(),
                    name: "minted".to_owned(),
                    lifetime_secs: 3_600,
                    absolute_lifetime_secs: None,
                    auth_method: AuthMethod::Token,
                    amr: Amr::empty(),
                    pending_mfa: false,
                    csrf_token: None,
                },
            )
            .await
            .expect("token");
        format!("Bearer {full}")
    }

    async fn api_key_audit(fixture: &Fleet) -> Vec<AuditEvent> {
        fixture
            .audit
            .search(&crate::audit::AuditFilters {
                resource_type: Some(AuditResourceType::ApiKey),
                ..Default::default()
            })
            .await
            .expect("audit search")
            .audits
    }

    #[tokio::test]
    async fn create_token_stores_and_echoes_allow_list() {
        let fixture = fleet_fixture().await;
        let bearer = mint_pat(&fixture, &fixture.owner, &["libredev:all"]).await;
        let allowed = uuid::Uuid::new_v4();
        let response = send(
            &fixture.app,
            Method::POST,
            "/api/v1/users/me/tokens",
            json!({ "name": "scoped", "allowed_resources": [allowed] }),
            &[("authorization", &bearer)],
        )
        .await;
        assert_eq!(response.status(), StatusCode::CREATED);
        let list = body_json(
            send(
                &fixture.app,
                Method::GET,
                "/api/v1/users/me/tokens",
                Value::Null,
                &[("authorization", &bearer)],
            )
            .await,
        )
        .await;
        let scoped = list
            .as_array()
            .expect("list")
            .iter()
            .find(|row| row["name"] == json!("scoped"))
            .expect("scoped token");
        assert_eq!(scoped["allowed_resources"], json!([allowed]));
        // The wire scopes view never carries the internal resource entries.
        assert_eq!(scoped["scopes"], json!(["libredev:all"]));

        // The allow-list now constrains the credential itself.
        let child = format!(
            "Bearer {}",
            body_json(
                send(
                    &fixture.app,
                    Method::POST,
                    "/api/v1/users/me/tokens",
                    json!({ "name": "child", "allowed_resources": [allowed] }),
                    &[("authorization", &bearer)],
                )
                .await
            )
            .await["token"]
                .as_str()
                .unwrap()
        );
        // Enforcement runs through the authorization funnel: the minted
        // credential's allow-list is intersected with the actor's role
        // grants on every check (roles allow `*`, the scope pins ids).
        use crate::authorization::{Action, Decision, Resource, resources};
        let child_id = child
            .strip_prefix("Bearer ")
            .expect("bearer")
            .split('_')
            .nth(2)
            .expect("id segment")
            .to_owned();
        let child_record = fixture
            .store
            .find_token_by_id(&child_id)
            .await
            .expect("row")
            .expect("child token");
        let child_auth = AuthContext {
            user: fixture.owner.clone(),
            token: child_record,
            transport: super::super::middleware::CredentialTransport::Bearer,
        };
        let authorizer =
            crate::authorization::Authorizer::from_context(&fixture.state, &child_auth)
                .await
                .expect("actor");
        let inside = authorizer.decision(
            Action::Read,
            &Resource::new(resources::WORKSPACE).with_id(allowed),
        );
        assert!(
            matches!(inside, Decision::Allow),
            "inside the list: {inside:?}"
        );
        let outside = authorizer.decision(
            Action::Read,
            &Resource::new(resources::WORKSPACE).with_id(uuid::Uuid::new_v4()),
        );
        match outside {
            Decision::Deny(reason) => assert_eq!(reason.code(), "scope_denied"),
            allow => panic!("outside the list must deny: {allow:?}"),
        }
    }

    #[tokio::test]
    async fn allow_listed_parent_narrows_children_and_refuses_wider() {
        let fixture = fleet_fixture().await;
        let parent_id = uuid::Uuid::new_v4();
        let other = uuid::Uuid::new_v4();
        // A restricted parent: scope read + token:manage, one id, 60s life.
        let (id, secret, full) = tokens::mint("pat").expect("mint");
        let hashed = fixture.service.tokens().hash_secret(&secret).expect("hash");
        fixture
            .store
            .create_token(
                &id,
                super::super::store::NewToken {
                    user_id: fixture.owner.id,
                    kind: TokenKind::Pat,
                    hashed_secret: hashed,
                    scopes: vec![
                        "read".to_owned(),
                        "token:manage".to_owned(),
                        super::super::store::resource_scope_entry(parent_id),
                    ],
                    name: "restricted".to_owned(),
                    lifetime_secs: 60,
                    absolute_lifetime_secs: None,
                    auth_method: AuthMethod::Token,
                    amr: Amr::empty(),
                    pending_mfa: false,
                    csrf_token: None,
                },
            )
            .await
            .expect("token");
        let bearer = format!("Bearer {full}");

        // Widening the resource list is refused outright.
        let response = send(
            &fixture.app,
            Method::POST,
            "/api/v1/users/me/tokens",
            json!({ "name": "wide", "allowed_resources": [parent_id, other] }),
            &[("authorization", &bearer)],
        )
        .await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);

        // Narrowing (and inheriting when omitted) both succeed.
        let response = send(
            &fixture.app,
            Method::POST,
            "/api/v1/users/me/tokens",
            json!({ "name": "inherited" }),
            &[("authorization", &bearer)],
        )
        .await;
        assert_eq!(response.status(), StatusCode::CREATED);
        let list = body_json(
            send(
                &fixture.app,
                Method::GET,
                "/api/v1/users/me/tokens",
                Value::Null,
                &[("authorization", &bearer)],
            )
            .await,
        )
        .await;
        let child = list
            .as_array()
            .expect("list")
            .iter()
            .find(|row| row["name"] == json!("inherited"))
            .expect("child");
        assert_eq!(child["allowed_resources"], json!([parent_id]));
        assert_eq!(child["scopes"], json!(["read", "token:manage"]));
        // The constrained parent caps the child's lifetime at its own.
        let child_expiry =
            chrono::DateTime::parse_from_rfc3339(child["expires_at"].as_str().expect("expiry"))
                .expect("parse")
                .with_timezone(&Utc);
        assert!(
            child_expiry <= Utc::now() + chrono::Duration::seconds(61),
            "child must not outlive the restricted parent: {child_expiry}"
        );
    }

    #[tokio::test]
    async fn fleet_listing_enforces_read_authority() {
        let fixture = fleet_fixture().await;
        let member_bearer = mint_pat(&fixture, &fixture.member, &["libredev:all"]).await;
        let owner_bearer = mint_pat(&fixture, &fixture.owner, &["libredev:all"]).await;

        // A member may never enumerate another principal's credentials.
        let response = send(
            &fixture.app,
            Method::GET,
            &format!("/api/v1/users/{}/tokens", fixture.owner.id),
            Value::Null,
            &[("authorization", &member_bearer)],
        )
        .await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);

        // Self listing through the fleet route stays open to the owner.
        let response = send(
            &fixture.app,
            Method::GET,
            &format!("/api/v1/users/{}/tokens", fixture.member.id),
            Value::Null,
            &[("authorization", &member_bearer)],
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);

        // An owner may read another user's page.
        let response = send(
            &fixture.app,
            Method::GET,
            &format!("/api/v1/users/{}/tokens", fixture.member.id),
            Value::Null,
            &[("authorization", &owner_bearer)],
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let page = body_json(response).await;
        assert_eq!(page.as_array().expect("page").len(), 1);

        // include_all is a site-wide read and stamps owner names.
        let response = send(
            &fixture.app,
            Method::GET,
            "/api/v1/users/me/tokens?include_all=true",
            Value::Null,
            &[("authorization", &member_bearer)],
        )
        .await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        let response = send(
            &fixture.app,
            Method::GET,
            "/api/v1/users/me/tokens?include_all=true",
            Value::Null,
            &[("authorization", &owner_bearer)],
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let page = body_json(response).await;
        assert_eq!(page.as_array().expect("page").len(), 2);
        assert!(
            page.as_array()
                .expect("page")
                .iter()
                .all(|row| row["username"].is_string())
        );
    }

    #[tokio::test]
    async fn fleet_create_revoke_and_sweep_enforce_authority_and_audit() {
        let fixture = fleet_fixture().await;
        let member_bearer = mint_pat(&fixture, &fixture.member, &["libredev:all"]).await;
        mint_pat(&fixture, &fixture.member, &["read"]).await;
        let victim_id = {
            let list = fixture
                .store
                .list_tokens_for_user(fixture.member.id)
                .await
                .expect("list");
            list.iter()
                .find(|token| {
                    token.name == "minted" && token.plain_scopes() == vec!["read".to_owned()]
                })
                .expect("victim")
                .id
                .clone()
        };

        // A member cannot mint or revoke for anyone but itself.
        let response = send(
            &fixture.app,
            Method::POST,
            &format!("/api/v1/users/{}/tokens", fixture.owner.id),
            json!({ "name": "escalation" }),
            &[("authorization", &member_bearer)],
        )
        .await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        let response = send(
            &fixture.app,
            Method::DELETE,
            &format!("/api/v1/users/{}/tokens/{victim_id}", fixture.owner.id),
            Value::Null,
            &[("authorization", &member_bearer)],
        )
        .await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        let response = send(
            &fixture.app,
            Method::DELETE,
            "/api/v1/users/{victim_id}/tokens",
            Value::Null,
            &[("authorization", &member_bearer)],
        )
        .await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        assert!(
            fixture
                .store
                .find_token_by_id(&victim_id)
                .await
                .expect("row")
                .expect("token")
                .revoked_at
                .is_none()
        );

        // The owner mints a scoped credential for the member. (A member
        // addressing itself through the fleet route above is its own token
        // page and legitimately mints; cross-user minting was refused.)
        let resource = uuid::Uuid::new_v4();
        let owner_bearer = mint_pat(&fixture, &fixture.owner, &["libredev:all"]).await;
        let response = send(
            &fixture.app,
            Method::POST,
            &format!("/api/v1/users/{}/tokens", fixture.member.username),
            json!({ "name": "ops-managed", "allowed_resources": [resource] }),
            &[("authorization", &owner_bearer)],
        )
        .await;
        assert_eq!(response.status(), StatusCode::CREATED);
        let created = body_json(response).await;
        let secret = created["token"].as_str().expect("secret").to_owned();

        // Audit: create recorded with the public name only, never the secret.
        let events = api_key_audit(&fixture).await;
        let created_event = events
            .iter()
            .find(|event| matches!(event.action, AuditAction::Create))
            .expect("create event");
        assert_eq!(
            created_event.additional_fields["owner_user_id"],
            json!(fixture.member.id)
        );
        let serialized = serde_json::to_string(created_event).expect("serialize");
        assert!(
            !serialized.contains(&secret),
            "audit leaked the token secret"
        );

        // Revoke one, then sweep the rest (offboarding).
        let response = send(
            &fixture.app,
            Method::DELETE,
            &format!("/api/v1/users/{}/tokens/{victim_id}", fixture.member.id),
            Value::Null,
            &[("authorization", &owner_bearer)],
        )
        .await;
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        assert!(
            fixture
                .store
                .find_token_by_id(&victim_id)
                .await
                .expect("row")
                .expect("token")
                .revoked_at
                .is_some()
        );
        let response = send(
            &fixture.app,
            Method::DELETE,
            &format!("/api/v1/users/{}/tokens", fixture.member.id),
            Value::Null,
            &[("authorization", &owner_bearer)],
        )
        .await;
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        assert!(
            fixture
                .store
                .list_tokens_for_user(fixture.member.id)
                .await
                .expect("list")
                .iter()
                .all(|token| token.revoked_at.is_some())
        );
        // The revoked credential no longer authenticates.
        let response = send(
            &fixture.app,
            Method::GET,
            "/api/v1/users/me/tokens",
            Value::Null,
            &[("authorization", &member_bearer)],
        )
        .await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        let events = api_key_audit(&fixture).await;
        assert!(events.iter().any(|event| {
            matches!(event.action, AuditAction::Delete)
                && event.additional_fields["revoked_count"]
                    .as_u64()
                    .unwrap_or(0)
                    >= 1
        }));
    }

    #[tokio::test]
    async fn fleet_listing_filters_expired_revoked_and_kind() {
        let fixture = fleet_fixture().await;
        let bearer = mint_pat(&fixture, &fixture.owner, &["libredev:all"]).await;
        // An expired PAT joins the store directly (the handler refuses one).
        let (id, secret, _) = tokens::mint("pat").expect("mint");
        let hashed = fixture.service.tokens().hash_secret(&secret).expect("hash");
        fixture
            .store
            .create_token(
                &id,
                super::super::store::NewToken {
                    user_id: fixture.owner.id,
                    kind: TokenKind::Pat,
                    hashed_secret: hashed,
                    scopes: vec!["read".to_owned()],
                    name: "stale".to_owned(),
                    lifetime_secs: -60,
                    absolute_lifetime_secs: None,
                    auth_method: AuthMethod::Token,
                    amr: Amr::empty(),
                    pending_mfa: false,
                    csrf_token: None,
                },
            )
            .await
            .expect("expired token");
        let names = |rows: &Value| -> Vec<String> {
            rows.as_array()
                .expect("list")
                .iter()
                .map(|row| row["name"].as_str().expect("name").to_owned())
                .collect()
        };
        let all = body_json(
            send(
                &fixture.app,
                Method::GET,
                "/api/v1/users/me/tokens",
                Value::Null,
                &[("authorization", &bearer)],
            )
            .await,
        )
        .await;
        assert_eq!(names(&all).len(), 2);
        let live = body_json(
            send(
                &fixture.app,
                Method::GET,
                "/api/v1/users/me/tokens?include_expired=false",
                Value::Null,
                &[("authorization", &bearer)],
            )
            .await,
        )
        .await;
        assert_eq!(names(&live), vec!["minted".to_owned()]);
        let bad_kind = send(
            &fixture.app,
            Method::GET,
            "/api/v1/users/me/tokens?kind=bogus",
            Value::Null,
            &[("authorization", &bearer)],
        )
        .await;
        assert_eq!(bad_kind.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn token_config_reports_the_lifetime_policy() {
        let fixture = fleet_fixture().await;
        let bearer = mint_pat(&fixture, &fixture.owner, &["libredev:all"]).await;
        let response = send(
            &fixture.app,
            Method::GET,
            "/api/v1/tokens/config",
            Value::Null,
            &[("authorization", &bearer)],
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let config = body_json(response).await;
        assert_eq!(
            config["default_token_lifetime_ms"],
            json!(7 * 24 * 3600 * 1_000)
        );
        assert!(config["max_token_lifetime_ms"].as_i64().expect("max") > 0);
    }

    /// Read back the stored scope list of a token by name.
    async fn stored_scopes(app: &axum::Router, bearer: &str, name: &str) -> Vec<String> {
        let page = body_json(
            send(
                app,
                Method::GET,
                "/api/v1/users/me/tokens",
                Value::Null,
                &[("authorization", bearer)],
            )
            .await,
        )
        .await;
        page.as_array()
            .expect("page")
            .iter()
            .find(|token| token["name"].as_str() == Some(name))
            .unwrap_or_else(|| panic!("token `{name}` missing from {page}"))["scopes"]
            .as_array()
            .expect("scopes")
            .iter()
            .map(|scope| scope.as_str().expect("scope string").to_owned())
            .collect()
    }

    #[tokio::test]
    async fn catalog_scopes_mint_verbatim_across_the_scope_contract_fix() {
        // The names the resource server honors (per the scope-contract
        // inventory) must mint exactly as requested: no renames, no drops.
        let fixture = fleet_fixture().await;
        let bearer = mint_pat(&fixture, &fixture.owner, &["libredev:all"]).await;
        let requested = [
            "file:create",
            "update",
            "deployment:read",
            "deployment:update",
        ];
        let response = send(
            &fixture.app,
            Method::POST,
            "/api/v1/users/me/tokens",
            json!({ "name": "contract", "scopes": requested }),
            &[("authorization", &bearer)],
        )
        .await;
        assert_eq!(response.status(), StatusCode::CREATED);
        let stored = stored_scopes(&fixture.app, &bearer, "contract").await;
        for scope in requested {
            assert!(
                stored.contains(&scope.to_owned()),
                "`{scope}` lost: {stored:?}"
            );
        }
        // The generic `read` name keeps minting verbatim (today's
        // scheduling quiet-hours GET gate keeps working).
        let response = send(
            &fixture.app,
            Method::POST,
            "/api/v1/users/me/tokens",
            json!({ "name": "reader", "scopes": ["read"] }),
            &[("authorization", &bearer)],
        )
        .await;
        assert_eq!(response.status(), StatusCode::CREATED);
        assert_eq!(
            stored_scopes(&fixture.app, &bearer, "reader").await,
            vec!["read".to_owned()]
        );
    }

    #[tokio::test]
    async fn legacy_audit_alias_mints_canonically_and_derives_forward() {
        let fixture = fleet_fixture().await;
        let bearer = mint_pat(&fixture, &fixture.owner, &["libredev:all"]).await;
        // A request naming the retired catalog name stores the canonical
        // name (migration-on-write; the alias is never persisted).
        let response = send(
            &fixture.app,
            Method::POST,
            "/api/v1/users/me/tokens",
            json!({ "name": "aliased", "scopes": ["audit:read"] }),
            &[("authorization", &bearer)],
        )
        .await;
        assert_eq!(response.status(), StatusCode::CREATED);
        assert_eq!(
            stored_scopes(&fixture.app, &bearer, "aliased").await,
            vec!["audit_log:read".to_owned()]
        );
        // Unknown names stay a 400 naming the offender.
        let response = send(
            &fixture.app,
            Method::POST,
            "/api/v1/users/me/tokens",
            json!({ "name": "bogus", "scopes": ["audit:write"] }),
            &[("authorization", &bearer)],
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);

        // Backward compatibility: a parent stored before the rename still
        // carries the legacy name. Deriving its intended authority in
        // canonical form must succeed, while widening still fails closed.
        let legacy_parent =
            mint_pat(&fixture, &fixture.owner, &["token:manage", "audit:read"]).await;
        let response = send(
            &fixture.app,
            Method::POST,
            "/api/v1/users/me/tokens",
            json!({ "name": "derived", "scopes": ["audit_log:read"] }),
            &[("authorization", &legacy_parent)],
        )
        .await;
        assert_eq!(
            response.status(),
            StatusCode::CREATED,
            "legacy parent cannot derive its own canonical authority"
        );
        let response = send(
            &fixture.app,
            Method::POST,
            "/api/v1/users/me/tokens",
            json!({ "name": "widened", "scopes": ["update"] }),
            &[("authorization", &legacy_parent)],
        )
        .await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }

    /// The exact catalog vocabulary as projected for discovery.
    fn projected_catalog() -> Vec<(String, String)> {
        crate::authn::store::scope_catalog()
            .into_iter()
            .map(|entry| (entry.name, entry.description))
            .collect()
    }

    #[tokio::test]
    async fn scope_catalog_is_public_read_only_and_exact() {
        // No credential is presented: discovery is a public read.
        let app = test_app();
        let response = send(&app, Method::GET, "/api/v1/auth/scopes", Value::Null, &[]).await;
        assert_eq!(response.status(), StatusCode::OK);
        let body = body_json(response).await;
        let entries = body["scopes"].as_array().expect("scopes array");
        let names: Vec<&str> = entries
            .iter()
            .map(|entry| entry["name"].as_str().expect("scope name"))
            .collect();
        let descriptions: Vec<&str> = entries
            .iter()
            .map(|entry| entry["description"].as_str().expect("scope description"))
            .collect();

        // Exact canonical catalog, in catalog order — and byte-identical to
        // the store projection the mint validates against.
        assert_eq!(
            projected_catalog(),
            names
                .iter()
                .zip(&descriptions)
                .map(|(name, description)| ((*name).to_owned(), (*description).to_owned()))
                .collect::<Vec<_>>()
        );
        assert_eq!(
            names,
            crate::authn::store::MINTABLE_SCOPES
                .iter()
                .copied()
                .collect::<Vec<_>>()
        );

        // Aliases and `resource:` entries stay excluded: discovery only
        // ever answers names a mint stores verbatim.
        for (alias, _) in crate::authn::store::SCOPE_ALIASES {
            assert!(
                !names.contains(alias),
                "alias `{alias}` leaked into discovery"
            );
        }
        assert!(
            names
                .iter()
                .all(|name| !name.starts_with(crate::authn::store::RESOURCE_ALLOW_PREFIX)),
            "resource allow-list entries are not scope vocabulary"
        );
        // Honest descriptions: non-empty and distinct per entry.
        assert!(
            descriptions
                .iter()
                .all(|description| !description.trim().is_empty())
        );
        let unique: std::collections::HashSet<&str> = descriptions.iter().copied().collect();
        assert_eq!(unique.len(), descriptions.len());

        // Read-only surface: a state-changing verb never answers the catalog.
        let response = send(&app, Method::POST, "/api/v1/auth/scopes", json!({}), &[]).await;
        assert!(
            !response.status().is_success(),
            "POST on the discovery route must never succeed"
        );
    }

    #[tokio::test]
    async fn discovered_scope_names_mint_and_unknown_names_are_refused() {
        let fixture = fleet_fixture().await;
        let bearer = mint_pat(&fixture, &fixture.owner, &["libredev:all"]).await;

        // Every name discovery advertises is accepted verbatim by the mint.
        let catalog: Vec<String> = crate::authn::store::scope_catalog()
            .into_iter()
            .map(|entry| entry.name)
            .collect();
        let response = send(
            &fixture.app,
            Method::POST,
            "/api/v1/users/me/tokens",
            json!({ "name": "discovered", "scopes": catalog }),
            &[("authorization", &bearer)],
        )
        .await;
        assert_eq!(response.status(), StatusCode::CREATED);
        let mut stored = stored_scopes(&fixture.app, &bearer, "discovered").await;
        let mut expected = catalog.clone();
        stored.sort();
        expected.sort();
        assert_eq!(stored, expected, "discovered names must mint verbatim");

        // Names the catalog does not list are refused with a 400 naming the
        // offender — the server, not the picker, stays the authority.
        let unlisted = [
            "audit_log",     // a type, not a scope verb
            "audit:readx",   // not even the alias
            "READ",          // case matters
            "read ",         // whitespace matters
            "libredev:all*", // invented wildcard
            &crate::authn::store::resource_scope_entry(uuid::Uuid::new_v4()),
        ];
        for scope in unlisted {
            let response = send(
                &fixture.app,
                Method::POST,
                "/api/v1/users/me/tokens",
                json!({ "name": "bogus", "scopes": [scope] }),
                &[("authorization", &bearer)],
            )
            .await;
            assert_eq!(
                response.status(),
                StatusCode::BAD_REQUEST,
                "mint accepted unlisted scope `{scope}`"
            );
        }
    }

    // ------------------------------------------ deployment password switch

    /// App on the configuration-root lane's `disable_password_auth` switch,
    /// with the same setup-token posture as `test_app`.
    fn password_switch_app(disabled: bool) -> (Router, Arc<InMemoryAuthStore>) {
        let mut config = libredev_config::Deployment::default();
        config.initial_setup.setup_token = Some(libredev_config::SecretString::new(SETUP_TOKEN));
        config.disable_password_auth = disabled;
        let store = Arc::new(InMemoryAuthStore::new());
        let app = store_app(store.clone(), config);
        (app, store)
    }

    #[tokio::test]
    async fn methods_report_the_password_switch() {
        // Default (flag absent) keeps reporting password sign-in available:
        // the default-false posture must never disable anything implicitly.
        let (app, _store) = password_switch_app(false);
        let response = send(&app, Method::GET, "/api/v1/auth/methods", Value::Null, &[]).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(body_json(response).await["password"], json!(true));

        // Flipped, the method reports false — unauthenticated, because the
        // posture is public and clients disable the form from it.
        let (app, _store) = password_switch_app(true);
        let response = send(&app, Method::GET, "/api/v1/auth/methods", Value::Null, &[]).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(body_json(response).await["password"], json!(false));
    }

    #[tokio::test]
    async fn disabled_password_auth_refuses_owner_login_but_bootstrap_stays_independent() {
        let (app, _store) = password_switch_app(true);

        // First-run bootstrap keeps its separate `initial_setup` policy: the
        // owner claim still succeeds with the valid setup token while the
        // steady-state sign-in switch is off.
        let response = send(
            &app,
            Method::POST,
            "/api/v1/bootstrap",
            bootstrap_body(),
            &[],
        )
        .await;
        assert_eq!(
            response.status(),
            StatusCode::CREATED,
            "bootstrap is governed by initial_setup alone"
        );

        // Steady-state password login refuses the OWNER it just created —
        // no role exemption — with an honest 403, not a credential failure.
        let response = send(
            &app,
            Method::POST,
            "/api/v1/auth/session",
            json!({"email": "owner@example.com", "password": PASSWORD}),
            &[],
        )
        .await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        let body = body_json(response).await;
        assert_eq!(body["code"], json!("FORBIDDEN"), "refusal body: {body}");

        // Default-path sanity (default-false behavior): with the flag unset,
        // the very same credentials still mint a session.
        let (app, _store) = password_switch_app(false);
        let response = send(
            &app,
            Method::POST,
            "/api/v1/bootstrap",
            bootstrap_body(),
            &[],
        )
        .await;
        assert_eq!(response.status(), StatusCode::CREATED);
        let response = send(
            &app,
            Method::POST,
            "/api/v1/auth/session",
            json!({"email": "owner@example.com", "password": PASSWORD}),
            &[],
        )
        .await;
        assert_eq!(response.status(), StatusCode::CREATED);
    }

    #[tokio::test]
    async fn disabled_password_auth_refuses_otp_request_and_redemption() {
        let (app, store) = password_switch_app(true);
        store
            .create_user("otp@example.com", "otpuser", PASSWORD, Role::Member)
            .await
            .expect("otp user");

        let response = send(
            &app,
            Method::POST,
            "/api/v1/auth/otp/request",
            json!({"email": "otp@example.com"}),
            &[],
        )
        .await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        // The refusal runs before any store write: no passcode is minted.
        let before = store
            .find_user_by_email("otp@example.com")
            .await
            .expect("store read")
            .expect("user row");
        assert!(
            before.hashed_otp.is_none(),
            "a refused OTP request must not store a passcode"
        );

        // Redemption is closed in lockstep, with the same posture, before
        // any OTP verification runs.
        let response = send(
            &app,
            Method::POST,
            "/api/v1/auth/otp/change-password",
            json!({"email": "otp@example.com", "otp": "123456", "password": NEW_PASSWORD}),
            &[],
        )
        .await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        let after = store
            .find_user_by_email("otp@example.com")
            .await
            .expect("store read")
            .expect("user row");
        assert_eq!(
            after.hashed_password, before.hashed_password,
            "a refused redemption must not touch the password"
        );

        // Default posture: with the flag unset, redemption of a never
        // requested passcode still answers the credential-shaped 401, not
        // a deployment disablement — the switch only exists when set.
        let (app, _store) = password_switch_app(false);
        let response = send(
            &app,
            Method::POST,
            "/api/v1/auth/otp/change-password",
            json!({"email": "otp@example.com", "otp": "123456", "password": NEW_PASSWORD}),
            &[],
        )
        .await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }
}
