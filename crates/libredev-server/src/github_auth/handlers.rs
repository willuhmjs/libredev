//! Routes for the GitHub relying-party sign-in flow:
//!
//! - `GET  /api/v1/auth/github/login`   — start the browser flow
//! - `GET  /api/v1/auth/github/callback` — complete it (GitHub's return)
//! - `GET  /api/v1/auth/github/device`  — begin GitHub's device flow (optional)
//! - `POST /api/v1/auth/github/device`  — poll one device authorization (optional)
//! - `POST /api/v1/users/{user}/github/convert` — begin password-proved conversion
//!
//! Login mints the one-shot flow state, seals it into the
//! `__Host-libredev_github_flow` cookie, and answers `302` with GitHub's
//! authorize URL (state + `S256` PKCE challenge). Callback validates the
//! sealed state, exchanges the code with the PKCE verifier, applies the
//! org/team gate and the verified-primary-email rule, resolves or
//! provisions the identity, honors the deployment MFA policy, and issues
//! the session. Every callback exit path clears the flow cookie, and all
//! four endpoints answer `Cache-Control: no-store`.
//!
//! Device flow: begin charges GitHub one device-authorization request and
//! returns the user code plus a sealed poll state; the poll verifies the
//! seal (digest binding + constant-time compare), forwards one poll to
//! GitHub, and — when GitHub finally issues the token — runs the exact
//! same identity pipeline as the callback before minting a session. The
//! seal nonce burns on that redemption, so a captured (`device_code`, state)
//! pair cannot mint a second session.
//!
//! Dependencies ride extensions (never the `State` extractor, which
//! cannot sit behind a `from_fn` layer until state resolves — the OIDC
//! lane's structural reason for the same shape).

use std::sync::Arc;

use axum::{
    Router,
    body::Body,
    extract::{
        Extension, Json, Query, Request,
        rejection::{JsonRejection, QueryRejection},
    },
    http::{HeaderMap, HeaderValue, StatusCode, header},
    middleware::{Next, from_fn},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::json;
use tower_http::add_extension::AddExtensionLayer;

use crate::{
    ApiError, AppState,
    audit::{AuditAction, AuditEvent, AuditRecorder, AuditResource, AuditResourceType, AuditUser},
    authn::{
        AuthService, cookies,
        store::{Amr, AuthMethod, Role, TokenKind, UserRecord, UserStatus},
    },
    mfa::{MfaService, PENDING_MFA_TTL_SECS, PrimaryOutcome},
    middleware::{ClientIp, request_id::RequestIdExt},
};

use super::{
    DEVICE_SEAL_GRACE_SECS, GithubAuthService, GithubAuthSettings, conversion as conversion_flow,
    flow::{self, FlowState},
    policy,
    provider::{DevicePoll, GithubToken, ProviderError},
    store::{GithubIdentityStore, GithubProvisionError},
};

/// Username collision attempts before giving up (mirrors the OIDC lane).
const MAX_USERNAME_ATTEMPTS: usize = 10;

/// Callback query. Everything is optional because GitHub's error return,
/// the missing-`code` case, and route probing all land here, and each must
/// answer its own envelope, not a deserialization rejection.
#[derive(Default, Deserialize)]
pub struct CallbackQuery {
    pub code: Option<String>,
    pub state: Option<String>,
    pub error: Option<String>,
    pub error_description: Option<String>,
}

impl std::fmt::Debug for CallbackQuery {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("CallbackQuery")
            .field("code", &self.code.as_ref().map(|_| "<redacted>"))
            .field("state", &self.state.as_ref().map(|_| "<redacted>"))
            .field("error", &self.error)
            .field("error_description", &self.error_description)
            .finish()
    }
}

/// Login query: optional path-only `redirect` target (sanitized), plus the
/// signed `convert` state used by account conversion. A malformed query (e.g.
/// `?redirect=%ZZ`) must not 400 in the browser: the rejection falls back to
/// `None` (home redirect).
#[derive(Debug, Default, Deserialize)]
pub struct LoginQuery {
    pub redirect: Option<String>,
    /// Signed conversion state returned by account-security initiation.
    pub convert: Option<String>,
}

fn query_or_default<T: for<'de> Deserialize<'de> + Default>(
    result: Result<Query<T>, QueryRejection>,
) -> T {
    match result {
        Ok(Query(value)) => value,
        Err(_) => T::default(),
    }
}

/// Device-poll request body.
#[derive(Deserialize)]
pub struct DevicePollRequest {
    pub device_code: String,
    pub state: String,
}

impl std::fmt::Debug for DevicePollRequest {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("DevicePollRequest")
            .field("device_code", &"<redacted>")
            .field("state", &"<redacted>")
            .finish()
    }
}

/// Begin response: GitHub's device-authorization fields plus the sealed
/// poll state the client must echo on every poll. Durations are seconds.
#[derive(Serialize)]
struct DeviceBeginView {
    device_code: String,
    state: String,
    user_code: String,
    verification_uri: String,
    verification_uri_complete: Option<String>,
    expires_in: i64,
    interval: i64,
}

impl std::fmt::Debug for DeviceBeginView {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("DeviceBeginView")
            .field("device_code", &"<redacted>")
            .field("state", &"<redacted>")
            .field("user_code", &self.user_code)
            .field("verification_uri", &self.verification_uri)
            .field("verification_uri_complete", &self.verification_uri_complete)
            .field("expires_in", &self.expires_in)
            .field("interval", &self.interval)
            .finish()
    }
}

/// Successful device redemption: a usable session token (the same value
/// `POST /auth/session` hands to non-browser clients).
#[derive(Serialize)]
struct DeviceSessionView {
    session_token: String,
}

impl std::fmt::Debug for DeviceSessionView {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("DeviceSessionView")
            .field("session_token", &"<redacted>")
            .finish()
    }
}

/// The GitHub sign-in routes (unauthenticated; budgets enforced in the
/// handlers). The device pair mounts only when configured, so an honest
/// 404 answers deployments that never enabled it.
pub fn github_routes(
    service: Arc<GithubAuthService>,
    auth: AuthService,
    mfa: Option<MfaService>,
    audit: Arc<AuditRecorder>,
) -> Router<AppState> {
    github_routes_with_db(service, auth, mfa, audit, None)
}

/// Production variant with the optional pool used by existing reconciliation.
/// The compatibility wrapper above keeps hand-built, in-memory harnesses
/// independent of Postgres.
pub fn github_routes_with_db(
    service: Arc<GithubAuthService>,
    auth: AuthService,
    mfa: Option<MfaService>,
    audit: Arc<AuditRecorder>,
    db: Option<sqlx::PgPool>,
) -> Router<AppState> {
    let mut router = Router::new()
        .route("/auth/github/login", get(login))
        .route("/auth/github/callback", get(callback))
        .route(
            "/users/{user}/github/convert",
            post(conversion_flow::convert),
        );
    if service.settings().device_authorization {
        router = router.route("/auth/github/device", get(device_begin).post(device_poll));
    }
    router
        .layer(AddExtensionLayer::new(service))
        .layer(AddExtensionLayer::new(auth))
        .layer(AddExtensionLayer::new(mfa))
        .layer(AddExtensionLayer::new(audit))
        .layer(AddExtensionLayer::new(db))
        .layer(from_fn(no_store))
}

/// GitHub routes wired against the application's stores: `user_identities`
/// through PostgreSQL when a pool is connected, otherwise an in-memory
/// identity store linked to the deployment's credential store. Returns
/// `None` (mount nothing, so the paths answer the 404 envelope) when
/// `github_signin` is unconfigured or its effective settings are invalid;
/// configuration failures are logged, never fatal at boot.
#[must_use]
pub fn github_routes_for(state: &AppState, auth: &AuthService) -> Option<Router<AppState>> {
    let config = state.config.github_signin.as_ref()?;
    let settings =
        match GithubAuthSettings::from_deployment(config, state.config.access_url.as_ref()) {
            Ok(settings) => settings,
            Err(error) => {
                tracing::error!(
                    error = %error,
                    "github_signin configuration invalid; routes not mounted"
                );
                return None;
            }
        };
    let identities: Arc<dyn GithubIdentityStore> = match &state.db {
        Some(pool) => Arc::new(super::store::PgGithubStore::new(pool.clone())),
        None => Arc::new(super::store::InMemoryGithubStore::linked(
            auth.store().clone(),
        )),
    };
    let service = match GithubAuthService::new(
        settings,
        auth.store().clone(),
        identities,
        state.audit.clone(),
    ) {
        Ok(service) => service,
        Err(error) => {
            tracing::error!(error = %error, "github_signin service could not be built; routes not mounted");
            return None;
        }
    };
    let service = match state.config.oidc.as_ref() {
        Some(oidc) => {
            match crate::oidc::OidcSettings::from_deployment(oidc, state.config.access_url.as_ref())
            {
                Ok(settings) if settings.group_sync.enabled => {
                    service.with_reconciliation(settings)
                }
                Ok(_) => service,
                Err(error) => {
                    tracing::warn!(error = %error, "OIDC reconciliation invalid; GitHub conversion will not reconcile groups");
                    service
                }
            }
        }
        None => service,
    };
    Some(github_routes_with_db(
        Arc::new(service),
        auth.clone(),
        state.mfa.clone(),
        state.audit.clone(),
        state.db.clone(),
    ))
}

/// Whether `/auth/methods` should advertise GitHub sign-in: the config
/// section exists AND its effective settings validate — exactly the
/// condition under which [`github_routes_for`] mounts the routes, so the
/// advertisement never promises an unmounted flow.
#[must_use]
pub fn sign_in_enabled(config: &libredev_config::Deployment) -> bool {
    config.github_signin.as_ref().is_some_and(|github| {
        GithubAuthSettings::from_deployment(github, config.access_url.as_ref()).is_ok()
    })
}

async fn login(
    Extension(service): Extension<Arc<GithubAuthService>>,
    ClientIp(ip): ClientIp,
    RequestIdExt(request_id): RequestIdExt,
    headers: HeaderMap,
    query: Result<Query<LoginQuery>, QueryRejection>,
) -> Result<Response, ApiError> {
    service
        .check_login_rate(&ip.to_string())
        .map_err(|retry| rate_limited("Too many login attempts.", retry))?;
    let LoginQuery { redirect, convert } = query_or_default(query);
    let converting = convert.is_some();
    let redirect = crate::oidc::flow::sanitize_redirect(redirect.as_deref().unwrap_or("/"));
    let mut flow_state = FlowState::new(&redirect, Utc::now()).map_err(|error| {
        ApiError::from(
            libredev_common::Error::internal("Could not start the login flow.").with_detail(error),
        )
    })?;
    if let Some(state) = convert.as_deref() {
        if !conversion_flow::is_conversion_state(state) {
            return Err(ApiError::from(libredev_common::Error::validation(
                "The GitHub account-linking state is invalid; start again.",
            )));
        }
        let conversion = conversion_flow::read_state(
            &service.settings().flow_cookie_key,
            &headers,
            Utc::now(),
            state,
            &service.provider().issuer(),
            &service.settings().redirect_url,
        )
        .map_err(|_| {
            ApiError::from(libredev_common::Error::unauthorized(
                "The GitHub account-linking flow expired or is invalid; start again.",
            ))
        })?;
        // GitHub has no OIDC nonce response. Its sealed nonce, PKCE verifier,
        // and conversion state are therefore bound together here and checked
        // again at callback; the nonce is also recorded in the claim snapshot.
        flow_state.state = conversion.state;
        flow_state.nonce = conversion.nonce;
        flow_state.verifier = conversion.verifier;
        flow_state.redirect = conversion.redirect;
    }
    let scopes = if converting {
        service.conversion_scopes()
    } else {
        service.settings().scopes()
    };
    let location = service
        .provider()
        .authorize_url(&flow_state, &scopes)
        .map_err(provider_error)?;
    let value = flow::encode_flow_cookie(&service.settings().flow_cookie_key, &flow_state)
        .map_err(|error| {
            ApiError::from(
                libredev_common::Error::internal("Could not start the login flow.")
                    .with_detail(error),
            )
        })?;
    tracing::info!(%ip, %request_id, "github login redirect issued");
    let mut response = found_redirect(location.as_str());
    append_cookie(&mut response, &flow::flow_cookie(&value))?;
    Ok(response)
}

#[allow(clippy::too_many_arguments, clippy::type_complexity)]
async fn callback(
    service: Extension<Arc<GithubAuthService>>,
    auth: AuthService,
    mfa: Extension<Option<MfaService>>,
    audit: Extension<Arc<AuditRecorder>>,
    db: Extension<Option<sqlx::PgPool>>,
    ClientIp(ip): ClientIp,
    RequestIdExt(request_id): RequestIdExt,
    headers: HeaderMap,
    query: Result<Query<CallbackQuery>, QueryRejection>,
) -> Response {
    let service = Arc::clone(&service.0);
    let query = query_or_default(query);
    let conversion_callback =
        conversion_flow::has_conversion_prefix(query.state.as_deref().unwrap_or(""))
            || flow::read_flow_cookie(&headers)
                .and_then(|value| {
                    flow::decode_flow_cookie(
                        &service.settings().flow_cookie_key,
                        &value,
                        Utc::now(),
                    )
                    .ok()
                })
                .is_some_and(|flow| conversion_flow::has_conversion_prefix(&flow.state));
    let outcome = complete_callback(
        &service,
        auth,
        mfa.0.as_ref(),
        &audit,
        db.0.as_ref(),
        &ip.to_string(),
        &request_id,
        &headers,
        query,
    )
    .await;
    let mut response = match outcome {
        Ok(response) => response,
        Err(error) => {
            if error.status().is_server_error() {
                tracing::warn!(%ip, %request_id, code = error.code(), "github callback failed");
            }
            error.into_response()
        }
    };
    // Both one-shot browser cookies are cleared on every outcome. Conversion
    // state is additionally burned server-side before any provider exchange.
    if let Err(error) = append_cookie(&mut response, &flow::clear_flow_cookie()) {
        return error.into_response();
    }
    if conversion_callback
        && let Err(error) =
            append_cookie(&mut response, &conversion_flow::clear_conversion_cookie())
    {
        return error.into_response();
    }
    response
}

/// The ordered callback steps; the wrapper clears the flow cookie.
#[allow(clippy::too_many_arguments)]
async fn complete_callback(
    service: &GithubAuthService,
    auth: AuthService,
    mfa: Option<&MfaService>,
    audit: &Arc<AuditRecorder>,
    db: Option<&sqlx::PgPool>,
    ip: &str,
    request_id: &str,
    headers: &HeaderMap,
    query: CallbackQuery,
) -> Result<Response, ApiError> {
    service
        .check_callback_rate(ip)
        .map_err(|retry| rate_limited("Too many callback attempts.", retry))?;

    // Steps 1/2: sealed, single-use flow state. Missing, tampered, or
    // expired is an authentication failure, never a redirect back to
    // login (the callback is a top-level navigation; a redirect loop
    // would hide the state).
    let flow_state = flow::read_flow_cookie(headers)
        .and_then(|value| {
            flow::decode_flow_cookie(&service.settings().flow_cookie_key, &value, Utc::now()).ok()
        })
        .ok_or_else(|| {
            ApiError::from(libredev_common::Error::unauthorized(
                "Login flow expired or invalid; start the sign-in again.",
            ))
        })?;
    if !flow_state.state_matches(query.state.as_deref().unwrap_or("")) {
        return Err(ApiError::from(libredev_common::Error::unauthorized(
            "Login flow state did not match; start the sign-in again.",
        )));
    }

    let conversion = if conversion_flow::has_conversion_prefix(&flow_state.state) {
        let conversion = conversion_flow::read_state(
            &service.settings().flow_cookie_key,
            headers,
            Utc::now(),
            &flow_state.state,
            &service.provider().issuer(),
            &service.settings().redirect_url,
        )
        .map_err(|_| {
            ApiError::from(libredev_common::Error::unauthorized(
                "The GitHub account-linking flow expired or is invalid; start again.",
            ))
        })?;
        if !conversion.matches_flow(&flow_state)
            || !service.burn_conversion_state(&conversion.state, conversion.exp)
        {
            return Err(ApiError::from(libredev_common::Error::unauthorized(
                "The GitHub account-linking flow was reused or does not match; start again.",
            )));
        }
        Some(conversion)
    } else {
        None
    };

    // Step 3: GitHub error returns (e.g. `error=access_denied`)
    // short-circuit the exchange with a 400 naming the error parameter.
    if let Some(error) = query.error.as_deref() {
        let description = query.error_description.as_deref().unwrap_or("none");
        tracing::warn!(error, description, %ip, %request_id, "github reported an authorization error");
        return Err(ApiError::from(libredev_common::Error::validation(format!(
            "GitHub refused the sign-in: {error}"
        ))));
    }
    let code = query.code.as_deref().ok_or_else(|| {
        ApiError::from(libredev_common::Error::validation(
            "Callback was missing the authorization code.",
        ))
    })?;

    // Step 4: exchange the code with the PKCE verifier. A stolen code
    // without the sealed verifier is useless to the thief.
    let token = service
        .provider()
        .exchange_code(code, &flow_state.verifier)
        .await
        .map_err(provider_error)?;

    // Steps 5-8: identity pipeline (profile, email rule, org/team gate,
    // identity resolve/provision). The flow nonce rides into the identity
    // claim snapshot for audit provenance.
    let user_agent = user_agent(headers);
    let signed_in = resolve_identity(
        service,
        &auth,
        &token,
        &flow_state.nonce,
        ip,
        conversion.as_ref(),
    )
    .await?;

    if let Some(conversion) = conversion.as_ref() {
        record_conversion_audit(
            audit,
            service,
            ip,
            user_agent,
            &signed_in.user,
            conversion,
            &signed_in.subject,
        )
        .await;
        revoke_old_interactive_sessions(&auth, &signed_in.user).await?;
        reconcile_conversion(service, auth.store(), audit, db, ip, user_agent, &signed_in).await?;
    }

    // Step 9: the same deployment MFA policy as every other primary.
    let pending_mfa = match mfa {
        Some(mfa) => {
            mfa.primary_outcome(&signed_in.user, AuthMethod::Oidc)
                .await?
                == PrimaryOutcome::Pending
        }
        None => false,
    };

    if pending_mfa {
        let pending = auth
            .issue_session(&signed_in.user, AuthMethod::Oidc, Amr::empty(), true)
            .await?;
        record_login_audit(audit, service, ip, user_agent, &signed_in, true).await;
        let mut response = found_redirect(&pending_mfa_location(&flow_state.redirect));
        // An older full session must not survive a login awaiting its
        // second factor.
        append_cookie(&mut response, &cookies::clear_session_cookie())?;
        append_cookie(
            &mut response,
            &cookies::mfa_cookie(&pending.token, PENDING_MFA_TTL_SECS),
        )?;
        if let Some(csrf) = pending.csrf_token.as_deref() {
            append_cookie(
                &mut response,
                &cookies::csrf_cookie_with_ttl(csrf, PENDING_MFA_TTL_SECS),
            )?;
        } else {
            append_cookie(&mut response, &cookies::clear_csrf_cookie())?;
        }
        return Ok(response);
    }

    let session = auth
        .issue_session(&signed_in.user, AuthMethod::Oidc, Amr::empty(), false)
        .await?;
    record_login_audit(audit, service, ip, user_agent, &signed_in, false).await;

    let mut response = found_redirect(&flow_state.redirect);
    append_cookie(&mut response, &cookies::session_cookie(&session.token))?;
    append_cookie(&mut response, &cookies::clear_mfa_cookie())?;
    if let Some(csrf) = session.csrf_token.as_deref() {
        append_cookie(&mut response, &cookies::csrf_cookie(csrf))?;
    }
    Ok(response)
}

/// `GET /auth/github/device`: begin GitHub's device authorization and
/// seal the poll state that binds the returned device code.
async fn device_begin(
    Extension(service): Extension<Arc<GithubAuthService>>,
    ClientIp(ip): ClientIp,
    RequestIdExt(request_id): RequestIdExt,
) -> Result<Response, ApiError> {
    service
        .check_device_begin_rate(&ip.to_string())
        .map_err(|retry| rate_limited("Too many device sign-in attempts.", retry))?;
    let device = service
        .provider()
        .authorize_device(&service.settings().scopes())
        .await
        .map_err(provider_error)?;
    let sealed = flow::seal_device_state(
        &service.settings().device_state_key,
        &device.device_code,
        device.expires_in + DEVICE_SEAL_GRACE_SECS,
        Utc::now(),
    )
    .map_err(|error| {
        ApiError::from(
            libredev_common::Error::internal("Could not start the device sign-in.")
                .with_detail(error),
        )
    })?;
    tracing::info!(%ip, %request_id, "github device authorization issued");
    Ok((
        StatusCode::OK,
        Json(DeviceBeginView {
            device_code: device.device_code,
            state: sealed,
            user_code: device.user_code,
            verification_uri: device.verification_uri,
            verification_uri_complete: device.verification_uri_complete,
            expires_in: device.expires_in,
            interval: device.interval,
        }),
    )
        .into_response())
}

/// `POST /auth/github/device`: one poll of a device authorization.
/// Pending answers are 400 envelopes carrying the exact RFC 8628 error
/// token in `detail` (the same contract the external-auth device lane
/// established for linking — stable tokens, prose may change).
async fn device_poll(
    Extension(service): Extension<Arc<GithubAuthService>>,
    auth: AuthService,
    mfa: Extension<Option<MfaService>>,
    audit: Extension<Arc<AuditRecorder>>,
    ClientIp(ip): ClientIp,
    body: Result<Json<DevicePollRequest>, JsonRejection>,
) -> Result<Response, ApiError> {
    service
        .check_device_poll_rate(&ip.to_string())
        .map_err(|retry| rate_limited("Too many device polls.", retry))?;
    let Json(request) = body
        .map_err(|error| ApiError::from(libredev_common::Error::validation(error.body_text())))?;
    if request.device_code.is_empty() || request.state.is_empty() {
        return Err(ApiError::from(libredev_common::Error::validation(
            "Device polling requires the device code and its state.",
        )));
    }
    let device_state = flow::open_device_state(
        &service.settings().device_state_key,
        &request.state,
        &request.device_code,
        Utc::now(),
    )
    .map_err(|error| {
        // RFC 8628 answers forged/expired/mismatched credentials with 400
        // (`invalid_request`/`invalid_grant`), and 400 is the envelope
        // variant that carries the technical `detail` token.
        ApiError::from(
            libredev_common::Error::validation(
                "Device sign-in state invalid; start the sign-in again.",
            )
            .with_detail(flow::FlowError::reason(&error)),
        )
    })?;
    let poll = service.provider().poll_device(&request.device_code).await;
    match poll {
        DevicePoll::Pending => Err(device_error(
            "The sign-in is still waiting for authorization.",
            "authorization_pending",
        )),
        DevicePoll::SlowDown => Err(device_error("Polling too fast; slow down.", "slow_down")),
        // Denied, expired, or rejected: the pair is terminal either way,
        // so burn the nonce best-effort (a concurrent double-poll losing
        // the burn still sees this refusal) and discard the replay flag.
        DevicePoll::Denied => {
            let _ = service.burn_device_nonce(&device_state.nonce, device_state.exp);
            Err(device_error(
                "The device authorization was denied.",
                "access_denied",
            ))
        }
        DevicePoll::Expired => {
            let _ = service.burn_device_nonce(&device_state.nonce, device_state.exp);
            Err(device_error(
                "The device code expired; start the sign-in again.",
                "expired_token",
            ))
        }
        DevicePoll::Rejected(detail) => {
            let _ = service.burn_device_nonce(&device_state.nonce, device_state.exp);
            Err(device_error(
                "The device authorization was refused.",
                &detail,
            ))
        }
        DevicePoll::Token(token) => {
            // First-caller-wins redemption: a replayed (code, state) pair
            // that reaches this point after the first redemption gets
            // the replay refusal instead of a second session, even
            // before GitHub's own single-use token rule answers.
            if !service.burn_device_nonce(&device_state.nonce, device_state.exp) {
                return Err(ApiError::from(
                    libredev_common::Error::validation(
                        "This device sign-in was already redeemed; start the sign-in again.",
                    )
                    .with_detail("replayed"),
                ));
            }
            redeem_device(
                service.as_ref(),
                auth,
                mfa.0.as_ref(),
                &audit,
                &token,
                &device_state.nonce,
                &ip.to_string(),
            )
            .await
        }
    }
}

/// Device redemption: same identity pipeline as the callback, then a
/// session token in the JSON body (headless clients carry it as a bearer
/// credential; the session cookie rides along for same-origin relays).
async fn redeem_device(
    service: &GithubAuthService,
    auth: AuthService,
    mfa: Option<&MfaService>,
    audit: &Arc<AuditRecorder>,
    token: &GithubToken,
    nonce: &str,
    ip: &str,
) -> Result<Response, ApiError> {
    let user_agent = "github-device-flow";
    let signed_in = resolve_identity(service, &auth, token, nonce, ip, None).await?;
    // A pending second factor cannot be handed off through a headless
    // poll: there is no browser to carry the MFA cookie. Refuse honestly
    // (the nonce is already burned); the user finishes in a browser.
    if let Some(mfa) = mfa
        && mfa
            .primary_outcome(&signed_in.user, AuthMethod::Oidc)
            .await?
            == PrimaryOutcome::Pending
    {
        return Err(ApiError::from(
            libredev_common::Error::forbidden(
                "This deployment requires a second factor; complete the sign-in in a browser.",
            )
            .with_detail("mfa_required"),
        ));
    }
    let session = auth
        .issue_session(&signed_in.user, AuthMethod::Oidc, Amr::empty(), false)
        .await?;
    record_login_audit(audit, service, ip, user_agent, &signed_in, false).await;
    let mut response = Json(DeviceSessionView {
        session_token: session.token.clone(),
    })
    .into_response();
    append_cookie(&mut response, &cookies::session_cookie(&session.token))?;
    if let Some(csrf) = session.csrf_token.as_deref() {
        append_cookie(&mut response, &cookies::csrf_cookie(csrf))?;
    }
    Ok(response)
}

/// The result of a completed identity resolution.
struct SignedIn {
    user: UserRecord,
    email: String,
    subject: String,
    provisioned: bool,
    /// Verified GitHub organizations and claims used only by conversion's
    /// call into the existing OIDC reconciliation implementation.
    reconciliation_claims: Option<(serde_json::Value, Vec<String>)>,
}

/// The shared identity pipeline: profile fetch, verified-primary-email
/// rule, org/team gate, identity resolve-or-provision. Both the callback
/// and the device redemption run it, so the policy can never differ
/// between transports.
async fn resolve_identity(
    service: &GithubAuthService,
    auth: &AuthService,
    token: &GithubToken,
    nonce: &str,
    ip: &str,
    conversion: Option<&conversion_flow::ConversionState>,
) -> Result<SignedIn, ApiError> {
    let settings = service.settings();
    let provider = service.provider();
    let gh_user = provider
        .user(&token.access_token)
        .await
        .map_err(provider_error)?;
    // A missing/zero id would bind every such login to one account
    // (Coder's guard, and the right one: the id is the identity anchor).
    if gh_user.id <= 0 || gh_user.login.trim().is_empty() {
        return Err(ApiError::from(libredev_common::Error::validation(
            "GitHub returned an unusable account identity.",
        )));
    }
    let emails = provider
        .emails(&token.access_token)
        .await
        .map_err(provider_error)?;
    let Some(email) = policy::select_primary_verified_email(&emails) else {
        return Err(ApiError::from(libredev_common::Error::validation(
            "Your primary email must be verified on GitHub before signing in.",
        )));
    };

    // Fetch memberships once for either the ordinary gate or conversion's
    // reconciliation input. Ordinary sign-in still skips this call entirely
    // when no organization/team gate needs it.
    let reconcile_enabled = conversion.is_some()
        && service
            .reconciliation()
            .is_some_and(|settings| settings.group_sync.enabled);
    let needs_memberships = settings.gate.requires_org_lookup() || reconcile_enabled;
    let mut memberships = Vec::new();
    if needs_memberships {
        memberships = provider
            .org_memberships(&token.access_token)
            .await
            .map_err(provider_error)?;
    }
    if settings.gate.requires_org_lookup() {
        let matched = settings.gate.matched_organizations(&memberships);
        if matched.is_empty() {
            tracing::info!(%ip, organizations = ?settings.gate.recognized_organizations(), "github login refused: no permitted organization membership");
            return Err(ApiError::from(libredev_common::Error::forbidden(
                "You aren't a member of an authorized GitHub organization.",
            )));
        }
        if !settings.gate.allowed_teams.is_empty() {
            let mut allowed = Vec::new();
            for (organization, slug) in settings.gate.team_candidates(&matched) {
                // A team the token cannot see is "not a member" — never
                // a hard failure.
                allowed.push(
                    provider
                        .team_member(&token.access_token, &organization, &slug, &gh_user.login)
                        .await
                        .unwrap_or(false),
                );
            }
            if !policy::teams_allowed(&allowed) {
                tracing::info!(%ip, teams = ?settings.gate.allowed_teams, "github login refused: no permitted team membership");
                return Err(ApiError::from(libredev_common::Error::forbidden(
                    "You aren't a member of an authorized GitHub team.",
                )));
            }
        }
    }

    let issuer = provider.issuer();
    let external_id = gh_user.id.to_string();
    let claims = json!({
        "login": gh_user.login,
        "github_id": gh_user.id,
        "name": gh_user.name,
        "email": email,
        "avatar_url": gh_user.avatar_url,
        "flow_nonce": nonce,
        "seen_at": Utc::now().to_rfc3339(),
        "fingerprint": policy::claims_fingerprint(&serde_json::json!({
            "login": gh_user.login, "github_id": gh_user.id, "email": email,
        })),
    });

    let reconciliation_claims = if reconcile_enabled {
        let mut organizations: Vec<String> = memberships
            .iter()
            .filter(|membership| membership.state.eq_ignore_ascii_case("active"))
            .map(|membership| membership.organization.trim().to_owned())
            .filter(|organization| !organization.is_empty())
            .collect();
        organizations.sort_by_key(|organization| organization.to_lowercase());
        organizations.dedup_by(|left, right| left.eq_ignore_ascii_case(right));
        let mut claims = claims.clone();
        claims["github_organizations"] = json!(organizations);
        if let Some(field) = service
            .reconciliation()
            .and_then(|settings| settings.group_sync.organization_field.as_deref())
            && insert_claim_path(&mut claims, field, json!(organizations)).is_err()
        {
            return Err(ApiError::from(libredev_common::Error::internal(
                "Could not map GitHub organizations for reconciliation.",
            )));
        }
        Some((claims, organizations))
    } else {
        None
    };

    let identities = service.identities();
    let existing = identities
        .find_identity(&issuer, &external_id)
        .await
        .map_err(ApiError::from)?;
    if let Some(conversion) = conversion {
        return convert_existing_identity(
            service,
            conversion,
            &email,
            &issuer,
            &external_id,
            &claims,
            existing.is_some(),
            reconciliation_claims,
        )
        .await;
    }
    if let Some(identity) = existing {
        let user = service
            .store()
            .find_user_by_id(identity.user_id)
            .await
            .map_err(ApiError::from)?
            .ok_or_else(|| {
                ApiError::from(libredev_common::Error::forbidden(
                    "That account cannot sign in with single sign-on.",
                ))
            })?;
        if user.login_type == AuthMethod::None {
            return Err(ApiError::from(libredev_common::Error::forbidden(
                "That account cannot sign in with single sign-on.",
            )));
        }
        match user.status {
            UserStatus::Suspended => {
                return Err(ApiError::from(libredev_common::Error::forbidden(
                    "That account cannot sign in with single sign-on.",
                )));
            }
            UserStatus::Dormant => {
                service
                    .store()
                    .reactivate_user(user.id)
                    .await
                    .map_err(ApiError::from)?;
            }
            UserStatus::Active => {}
        }
        // Refresh the claim snapshot on every successful login; a write
        // failure is logged, not fatal (the identity is already verified).
        if let Err(error) = identities
            .refresh_profile(&issuer, &external_id, &claims)
            .await
        {
            tracing::warn!(%ip, error = %error, "github identity refresh write failed");
        }
        return Ok(SignedIn {
            user,
            email,
            subject: external_id,
            provisioned: false,
            reconciliation_claims: None,
        });
    }

    // NO email-fallback linking (the OIDC lane's rule, same threat):
    // binding by claimed email lets a victim-issued GitHub token hijack
    // an existing account.
    if service
        .store()
        .find_user_by_email(&email)
        .await
        .map_err(ApiError::from)?
        .is_some()
    {
        tracing::info!(%ip, "github login refused: email matches an unlinked account");
        return Err(ApiError::from(libredev_common::Error::forbidden(
            "That email belongs to an account without a linked identity; an administrator can recover it, or the user can link from account security settings.",
        )));
    }
    let user = provision(
        service,
        auth,
        &gh_user.login,
        &email,
        &issuer,
        &external_id,
        &claims,
    )
    .await?;
    Ok(SignedIn {
        user,
        email,
        subject: external_id,
        provisioned: true,
        reconciliation_claims: None,
    })
}

/// Convert only an existing password user. This branch is deliberately before
/// ordinary identity reuse/provisioning: a conversion can never turn an email
/// match into a new account or silently reuse somebody else's subject.
#[allow(clippy::too_many_arguments)]
async fn convert_existing_identity(
    service: &GithubAuthService,
    conversion: &conversion_flow::ConversionState,
    email: &str,
    issuer: &str,
    external_id: &str,
    claims: &serde_json::Value,
    subject_bound: bool,
    reconciliation_claims: Option<(serde_json::Value, Vec<String>)>,
) -> Result<SignedIn, ApiError> {
    if subject_bound {
        return Err(ApiError::from(libredev_common::Error::conflict(
            "That GitHub identity is already linked; use ordinary sign-in instead.",
        )));
    }
    let store = service.store();
    let mut user = store
        .find_user_by_id(conversion.user_id)
        .await
        .map_err(ApiError::from)?
        .ok_or_else(|| {
            ApiError::from(libredev_common::Error::forbidden(
                "The account being linked no longer exists.",
            ))
        })?;
    let expected_email = conversion.email.trim().to_lowercase();
    let verified_email = email.trim().to_lowercase();
    if expected_email != verified_email || user.email.trim().to_lowercase() != expected_email {
        return Err(ApiError::from(libredev_common::Error::forbidden(
            "The verified GitHub email does not belong to the account being linked.",
        )));
    }
    let email_owner = store
        .find_user_by_email(&verified_email)
        .await
        .map_err(ApiError::from)?
        .ok_or_else(|| {
            ApiError::from(libredev_common::Error::forbidden(
                "The verified GitHub email does not belong to the account being linked.",
            ))
        })?;
    if email_owner.id != user.id {
        return Err(ApiError::from(libredev_common::Error::forbidden(
            "The verified GitHub email belongs to another account.",
        )));
    }
    if user.login_type != AuthMethod::Password || user.hashed_password.is_empty() {
        return Err(ApiError::from(libredev_common::Error::forbidden(
            "This account does not have password authentication available for conversion.",
        )));
    }
    match user.status {
        UserStatus::Suspended => {
            return Err(ApiError::from(libredev_common::Error::forbidden(
                "That account cannot sign in with GitHub.",
            )));
        }
        UserStatus::Dormant | UserStatus::Active => {}
    }
    if service
        .identities()
        .find_identity_by_user(user.id)
        .await
        .map_err(ApiError::from)?
        .is_some()
    {
        return Err(ApiError::from(libredev_common::Error::conflict(
            "That account is already linked to a GitHub identity.",
        )));
    }
    service
        .identities()
        .bind_identity(user.id, &user.email, issuer, external_id, claims)
        .await
        .map_err(|error| match error {
            crate::authn::store::StoreError::Conflict(_) => {
                ApiError::from(libredev_common::Error::conflict(
                    "That GitHub identity or account is already linked.",
                ))
            }
            other @ crate::authn::store::StoreError::Internal(_) => ApiError::from(other),
        })?;
    if user.status == UserStatus::Dormant {
        store
            .reactivate_user(user.id)
            .await
            .map_err(ApiError::from)?;
        user.status = UserStatus::Active;
    }
    Ok(SignedIn {
        user,
        email: email.to_owned(),
        subject: external_id.to_owned(),
        provisioned: false,
        reconciliation_claims,
    })
}

/// Insert a configured dotted claim path without overwriting a scalar
/// intermediate value. Reconciliation must fail closed if its input cannot be
/// represented faithfully.
fn insert_claim_path(
    root: &mut serde_json::Value,
    path: &str,
    value: serde_json::Value,
) -> Result<(), &'static str> {
    if path.trim().is_empty() || path.split('.').any(str::is_empty) {
        return Err("empty claim path");
    }
    let mut current = root;
    for part in path.split('.') {
        let object = current
            .as_object_mut()
            .ok_or("claim path crosses a scalar value")?;
        current = object
            .entry(part.to_owned())
            .or_insert_with(|| serde_json::json!({}));
    }
    *current = value;
    Ok(())
}

/// Provision a fresh account: first-user-owner rule first (under the same
/// process lock as `/bootstrap`), then `allow_signups`, then
/// collision-suffixed usernames.
async fn provision(
    service: &GithubAuthService,
    auth: &AuthService,
    login: &str,
    email: &str,
    issuer: &str,
    external_id: &str,
    claims: &serde_json::Value,
) -> Result<UserRecord, ApiError> {
    let _guard = auth.inner.bootstrap_lock.lock().await;
    let is_first = auth.store().count_users().await.map_err(ApiError::from)? == 0;
    if !is_first && !service.settings().allow_signups {
        return Err(ApiError::from(libredev_common::Error::forbidden(
            "User signups are disabled; an administrator must create the account first.",
        )));
    }
    let role = if is_first { Role::Owner } else { Role::Member };
    let base = policy::normalize_username(login);
    let suffixes = policy::random_suffixes(MAX_USERNAME_ATTEMPTS).map_err(|detail| {
        ApiError::from(
            libredev_common::Error::internal("Could not generate a username.").with_detail(detail),
        )
    })?;
    for username in policy::candidate_usernames(&base, suffixes) {
        match service
            .identities()
            .provision_user(email, &username, role, issuer, external_id, claims)
            .await
        {
            Ok(user) => return Ok(user),
            Err(GithubProvisionError::UsernameTaken) => {}
            Err(GithubProvisionError::EmailTaken) => {
                return Err(ApiError::from(libredev_common::Error::forbidden(
                    "That email belongs to an account without a linked identity; an administrator can recover it, or the user can link from account security settings.",
                )));
            }
            Err(GithubProvisionError::Failed(error)) => return Err(ApiError::from(error)),
        }
    }
    Err(ApiError::from(libredev_common::Error::conflict(
        "Could not derive a unique username from the GitHub login; contact an administrator.",
    )))
}

/// Audit the successful login, plus a `register` event when the login
/// created the account. `login_type` is `"github"` here even though the
/// session itself carries the federated `oidc` method (module docs).
async fn record_login_audit(
    audit: &AuditRecorder,
    service: &GithubAuthService,
    ip: &str,
    user_agent: &str,
    signed_in: &SignedIn,
    pending_mfa: bool,
) {
    let user = &signed_in.user;
    let actor = AuditUser {
        id: user.id,
        username: user.username.clone(),
        name: user.username.clone(),
        avatar_url: String::new(),
        email: user.email.clone(),
        status: format!("{:?}", user.status).to_lowercase(),
    };
    let issuer = service.provider().issuer();
    if signed_in.provisioned {
        let event = AuditEvent::background(
            AuditAction::Register,
            AuditResource::new(AuditResourceType::User, user.id.to_string())
                .with_target(user.username.clone()),
        )
        .with_ip(ip)
        .with_user_agent(user_agent)
        .with_actor(actor.clone())
        .with_additional(json!({"login_type": "github", "issuer": issuer}));
        if let Err(error) = audit.record(&event).await {
            tracing::warn!(error = %error, "github register audit record failed");
        }
    }
    let event = AuditEvent::background(
        AuditAction::Login,
        AuditResource::new(AuditResourceType::User, user.id.to_string())
            .with_target(user.username.clone()),
    )
    .with_ip(ip)
    .with_user_agent(user_agent)
    .with_actor(actor)
    .with_additional(json!({
        "login_type": "github",
        "issuer": issuer,
        "external_id": signed_in.subject,
        "email": signed_in.email,
        "mfa_pending": pending_mfa,
    }));
    if let Err(error) = audit.record(&event).await {
        tracing::warn!(error = %error, "github login audit record failed");
    }
}

/// Record the verified link after the atomic store bind. No OAuth state,
/// PKCE verifier, password, or provider token enters the audit payload.
async fn record_conversion_audit(
    audit: &AuditRecorder,
    service: &GithubAuthService,
    ip: &str,
    user_agent: &str,
    user: &UserRecord,
    conversion: &conversion_flow::ConversionState,
    subject: &str,
) {
    let initiator = service
        .store()
        .find_user_by_id(conversion.initiator_id)
        .await
        .ok()
        .flatten()
        .unwrap_or_else(|| user.clone());
    let actor = AuditUser {
        id: initiator.id,
        username: initiator.username.clone(),
        name: initiator.username.clone(),
        avatar_url: String::new(),
        email: initiator.email.clone(),
        status: format!("{:?}", initiator.status).to_lowercase(),
    };
    let event = AuditEvent::background(
        AuditAction::Write,
        AuditResource::new(AuditResourceType::User, user.id.to_string())
            .with_target(user.username.clone()),
    )
    .with_ip(ip)
    .with_user_agent(user_agent)
    .with_actor(actor)
    .with_additional(json!({
        "github_conversion": "completed",
        "target_user_id": user.id,
        "initiator_id": conversion.initiator_id,
        "admin_initiated": conversion.admin_initiated,
        "issuer": conversion.issuer,
        "external_id": subject,
    }));
    if let Err(error) = audit.record(&event).await {
        tracing::warn!(error = %error, "github conversion audit record failed");
    }
}

async fn revoke_old_interactive_sessions(
    auth: &AuthService,
    user: &UserRecord,
) -> Result<(), ApiError> {
    let tokens = auth.store().list_tokens_for_user(user.id).await?;
    for token in tokens
        .into_iter()
        .filter(|token| token.kind == TokenKind::Session && token.revoked_at.is_none())
    {
        auth.store().revoke_token(&token.id).await?;
    }
    Ok(())
}

async fn reconcile_conversion(
    service: &GithubAuthService,
    auth_store: &crate::authn::store::StoreHandle,
    audit: &AuditRecorder,
    db: Option<&sqlx::PgPool>,
    ip: &str,
    user_agent: &str,
    signed_in: &SignedIn,
) -> Result<(), ApiError> {
    let Some((claims, groups)) = signed_in.reconciliation_claims.as_ref() else {
        return Ok(());
    };
    let Some(settings) = service.reconciliation() else {
        return Ok(());
    };
    if !settings.group_sync.enabled {
        return Ok(());
    }
    let Some(db) = db else {
        tracing::warn!("GitHub conversion reconciliation enabled without a database; skipping");
        return Ok(());
    };
    match crate::oidc::reconcile::sync_user(
        db,
        settings,
        auth_store,
        audit,
        &signed_in.user,
        claims,
        groups,
        false,
        ip,
        user_agent,
    )
    .await
    {
        Ok(outcome) if outcome.plan.suspend => Err(ApiError::from(
            libredev_common::Error::forbidden("That account cannot sign in with GitHub."),
        )),
        Ok(_) => Ok(()),
        Err(error) => {
            tracing::warn!(error = %error, user_id = %signed_in.user.id, "github conversion reconciliation failed; continuing with existing grants");
            Ok(())
        }
    }
}

fn user_agent(headers: &HeaderMap) -> &str {
    headers
        .get(header::USER_AGENT)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default()
}

/// Build the same-site pending-MFA handoff, preserving the sanitized
/// post-login destination.
fn pending_mfa_location(redirect: &str) -> String {
    let query = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("redirect_uri", redirect)
        .finish();
    format!("/auth/mfa?{query}")
}

/// A `302 Found` carrying `Location` (axum 0.8 only ships 303/307/308
/// helpers; the OIDC browser handoff precedent builds the status directly).
fn found_redirect(location: &str) -> Response {
    let mut response = Response::new(Body::empty());
    *response.status_mut() = StatusCode::FOUND;
    if let Ok(value) = HeaderValue::from_str(location) {
        response.headers_mut().insert(header::LOCATION, value);
    }
    response
}

/// `Cache-Control: no-store` on every endpoint: the authorization redirect
/// embeds one-time state, the callback rides an authorization code, and
/// the device pair carries redeemable credentials.
async fn no_store(request: Request, next: Next) -> Response {
    let mut response = next.run(request).await;
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

/// Append a `Set-Cookie` header (mirrors the authn handler helper; a
/// cookie this malformed is a programmer error surfaced as a 500).
fn append_cookie(response: &mut Response, value: &str) -> Result<(), ApiError> {
    let value = HeaderValue::from_str(value).map_err(|error| {
        ApiError::from(
            libredev_common::Error::internal("Could not construct cookie.").with_detail(error),
        )
    })?;
    response.headers_mut().append(header::SET_COOKIE, value);
    Ok(())
}

fn rate_limited(message: &str, retry_after: std::time::Duration) -> ApiError {
    ApiError::from(libredev_common::Error::rate_limited(
        message,
        Some(retry_after),
    ))
}

/// Device-poll refusals: 400 envelopes whose `detail` is the exact
/// RFC 8628 token (the client branches on the token, never the prose).
fn device_error(message: &str, token: &str) -> ApiError {
    ApiError::from(libredev_common::Error::validation(message).with_detail(token.to_owned()))
}

/// Provider failures map onto the spec-17 envelope: GitHub refusals and
/// unusable payloads are a bad-login 400, transport trouble is a 503, and
/// configuration faults are an unavailable service.
fn provider_error(error: ProviderError) -> ApiError {
    match error {
        ProviderError::Verification(detail) => ApiError::from(
            libredev_common::Error::validation("The GitHub response could not be verified.")
                .with_detail(detail),
        ),
        ProviderError::Configuration(detail) => ApiError::from(
            libredev_common::Error::unavailable("The GitHub sign-in is misconfigured.")
                .with_detail(detail),
        ),
        ProviderError::Transport(detail) => ApiError::from(
            libredev_common::Error::unavailable("GitHub could not be reached.").with_detail(detail),
        ),
    }
}
