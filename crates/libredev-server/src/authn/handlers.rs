use axum::{
    Json, Router,
    extract::{Path, Request, State, rejection::JsonRejection},
    http::{HeaderValue, StatusCode, header},
    middleware::{Next, from_fn},
    response::{IntoResponse, Response},
    routing::{get, post, put},
};
use chrono::{Duration as ChronoDuration, Utc};
use serde::{Deserialize, Serialize};
use std::fmt;
use tower_http::add_extension::AddExtensionLayer;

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
const SCOPES: &[&str] = &[
    "libredev:all",
    "read",
    "workspace:create",
    "workspace:start",
    "workspace:stop",
    "template:manage",
    "user:manage",
    "token:manage",
    "audit:read",
    "connection:use",
    "provisioner:daemon",
];

pub fn auth_router(service: AuthService) -> Router<AppState> {
    Router::new()
        .route("/auth/session", post(login).delete(logout))
        .route("/auth/methods", get(methods))
        .route("/bootstrap", post(bootstrap))
        .route("/users/me/tokens", get(list_tokens).post(create_token))
        .route("/tokens/{id}", get(get_token).delete(delete_token))
        .route("/tokens/{id}/expire", post(expire_token))
        .route("/users/me/password", put(change_password))
        .route("/auth/otp/request", post(otp_request))
        .route("/auth/otp/change-password", post(otp_change_password))
        .route("/auth/password/validate", post(validate_password_endpoint))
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
async fn methods(State(state): State<AppState>, service: AuthService) -> Json<AuthMethods> {
    Json(AuthMethods {
        password: true,
        oidc: service.oidc_enabled(),
        mfa: state.mfa.is_some(),
        passkey_only_when_enrolled: state
            .mfa
            .as_ref()
            .is_some_and(|mfa| mfa.settings().passkey_only_when_enrolled),
        device_flow: false,
    })
}

/// Password login. Beyond the credential check this is where the spec-10
/// login gate lives (the `mfa` module's handoff-4 call sites): the
/// passkey-only refusal and the `--require-mfa` policy run after the first
/// factor succeeded, and a gated login answers `201` with `mfa_required` and
/// a pending session carried only by the `__Host-libredev_mfa` cookie. Users
/// that failed (or never existed) return through the constant
/// `invalid_login` above, so the gate never becomes an enumeration oracle.
async fn login(
    State(state): State<AppState>,
    service: AuthService,
    ClientIp(ip): ClientIp,
    Json(body): Json<LoginRequest>,
) -> Result<Response, ApiError> {
    service.check_login(&ip.to_string())?;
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

async fn bootstrap(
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

#[derive(Debug, Serialize)]
pub struct TokenView {
    id: String,
    user_id: uuid::Uuid,
    name: String,
    kind: TokenKind,
    scopes: Vec<String>,
    created_at: chrono::DateTime<Utc>,
    expires_at: chrono::DateTime<Utc>,
    last_used_at: Option<chrono::DateTime<Utc>>,
    revoked_at: Option<chrono::DateTime<Utc>>,
}

impl From<TokenRecord> for TokenView {
    fn from(token: TokenRecord) -> Self {
        Self {
            id: token.id,
            user_id: token.user_id,
            name: token.name,
            kind: token.kind,
            scopes: token.scopes,
            created_at: token.created_at,
            expires_at: token.expires_at,
            last_used_at: token.last_used_at,
            revoked_at: token.revoked_at,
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
    service.check_login(&auth.user.id.to_string())?;
    auth.require_scope("token:manage")?;
    // Parity with the reference server: an omitted scope list inherits the
    // caller's scopes; an explicit list must stay a subset of them. Either
    // way derivation can never widen authority (checked just below).
    let scopes = if body.scopes.is_empty() {
        auth.token.scopes.clone()
    } else {
        canonical_scopes(&body.scopes)?
    };
    if !auth
        .token
        .scopes
        .iter()
        .any(|scope| scope == "libredev:all")
        && scopes
            .iter()
            .any(|scope| !auth.token.scopes.contains(scope))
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
    if !auth
        .token
        .scopes
        .iter()
        .any(|scope| scope == "libredev:all")
    {
        let remaining = (auth.token.expires_at - Utc::now()).num_seconds().max(1);
        lifetime = lifetime.min(remaining);
    }
    let (id, secret, full) = tokens::mint("pat").map_err(token_error)?;
    let hashed_secret = service.tokens().hash_secret(&secret).map_err(token_error)?;
    let name = body
        .name
        .filter(|name| !name.trim().is_empty())
        .unwrap_or_else(|| format!("token-{id}"));
    service
        .store()
        .create_token(
            &id,
            super::store::NewToken {
                user_id: auth.user.id,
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
    Ok((
        StatusCode::CREATED,
        Json(CreateTokenResponse { token: full }),
    ))
}

async fn list_tokens(
    auth: AuthContext,
    service: AuthService,
) -> Result<Json<Vec<TokenView>>, ApiError> {
    auth.require_scope("token:manage")?;
    let tokens = service
        .store()
        .list_tokens_for_user(auth.user.id)
        .await?
        .into_iter()
        .filter(|token| token.kind == TokenKind::Pat)
        .map(TokenView::from)
        .collect();
    Ok(Json(tokens))
}

async fn get_token(
    auth: AuthContext,
    service: AuthService,
    Path(id): Path<String>,
) -> Result<Json<TokenView>, ApiError> {
    auth.require_scope("token:manage")?;
    let token = owned_token(&auth, &service, &id).await?;
    Ok(Json(token.into()))
}

async fn delete_token(
    auth: AuthContext,
    service: AuthService,
    Path(id): Path<String>,
) -> Result<StatusCode, ApiError> {
    auth.require_scope("token:manage")?;
    let token = owned_token(&auth, &service, &id).await?;
    service.store().revoke_token(&token.id).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn expire_token(
    auth: AuthContext,
    service: AuthService,
    Path(id): Path<String>,
) -> Result<StatusCode, ApiError> {
    delete_token(auth, service, Path(id)).await
}

async fn owned_token(
    auth: &AuthContext,
    service: &AuthService,
    id: &str,
) -> Result<TokenRecord, ApiError> {
    let token = service
        .store()
        .find_token_by_id(id)
        .await?
        .ok_or_else(|| ApiError::from(libredev_common::Error::not_found()))?;
    if token.user_id != auth.user.id && auth.user.role != Role::Owner {
        return Err(ApiError::from(libredev_common::Error::not_found()));
    }
    Ok(token)
}

#[derive(Debug, Deserialize)]
pub struct OtpRequest {
    email: String,
}

async fn otp_request(
    service: AuthService,
    ClientIp(ip): ClientIp,
    Json(body): Json<OtpRequest>,
) -> Result<StatusCode, ApiError> {
    service.check_otp_request(&ip.to_string())?;
    let code = numeric_code()?;
    let hashed = service.passwords().hash(&code).map_err(|error| {
        ApiError::from(
            libredev_common::Error::internal("Could not hash one-time passcode.")
                .with_detail(error),
        )
    })?;
    if let Some(user) = service.store().find_user_by_email(&body.email).await?
        && let Err(error) = service
            .store()
            .set_one_time_passcode(
                user.id,
                &hashed,
                Utc::now() + ChronoDuration::minutes(OTP_LIFETIME_MINUTES),
            )
            .await
    {
        tracing::warn!(%error, "Could not store one-time passcode.");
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

async fn otp_change_password(
    service: AuthService,
    ClientIp(ip): ClientIp,
    Json(body): Json<OtpChangeRequest>,
) -> Result<StatusCode, ApiError> {
    service.check_otp_verification(&ip.to_string())?;
    let password_validation = validate_password(&body.password, DEFAULT_ENTROPY_FLOOR);
    let user = service.store().find_user_by_email(&body.email).await?;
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
            .is_some_and(|user| user.otp_expires_at.is_some_and(|expiry| expiry > now));
    if !valid {
        return Err(invalid_otp());
    }
    let user = user.ok_or_else(invalid_otp)?;
    let redeemed = service
        .store()
        .consume_one_time_passcode(
            user.id,
            &expected_hashed_otp,
            hashed_password.as_deref().unwrap_or(""),
            now,
        )
        .await?;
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

async fn change_password(
    auth: AuthContext,
    service: AuthService,
    Json(body): Json<ChangePasswordRequest>,
) -> Result<Response, ApiError> {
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

fn canonical_scopes(requested: &[String]) -> Result<Vec<String>, ApiError> {
    let mut scopes = Vec::new();
    for scope in requested {
        if !SCOPES.contains(&scope.as_str()) {
            return Err(ApiError::from(
                libredev_common::Error::validation("Unknown token scope.")
                    .with_validation("scopes", scope),
            ));
        }
        if !scopes.contains(scope) {
            scopes.push(scope.clone());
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
    use crate::{
        authn::{
            InMemoryAuthStore,
            passwords::{Argon2Params, PasswordHasher},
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
}
