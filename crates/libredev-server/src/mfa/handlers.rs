//! HTTP surface for passkeys, TOTP, recovery codes, and the pending-MFA gate.
//!
//! Mounted alongside `authn::auth_router`; the routes here replace the
//! `UNAVAILABLE` stubs in `authn/handlers.rs` (see the module handoffs in
//! [`crate::mfa`]). Authentication is one of two actors:
//!
//! - [`MfaActor::Full`]: a completed session via [`crate::authn::AuthContext`]
//!   (`require_session` semantics: revocation, expiry, CSRF, and
//!   `pending_mfa` rejection all apply).
//! - [`MfaActor::Pending`]: the 5-minute pending-MFA session carried only by
//!   the `__Host-libredev_mfa` cookie. Pending sessions can reach the
//!   `/auth/mfa/*` and `/auth/passkey/*` routes; everything in `authn`
//!   refuses them, which is the spec-10 "only the MFA routes are reachable"
//!   rule enforced by construction.
//!
//! Two spec-10 statuses are carried here rather than through
//! `libredev_common::Error` (whose taxonomy has neither yet): `428
//! Precondition Required` (step-up) and `410 Gone` (expired ceremony),
//! both built by [`crate::mfa::stepup`] and surfaced through [`RouteError`].
//!
//! Security posture (R6-A): code-guessing attempts at `/auth/mfa/verify`
//! charge a shared per-account and per-IP budget (see the `rate` module);
//! passkey ceremonies charge [`MfaService::check_ceremony`]'s 10/min budget.
//! Failed second-factor outcomes answer one constant message per class, and
//! factor-lifecycle changes are audited without any secret material.
//!
//! Passkey self-service reads (status and listing) gate on the narrow
//! `read_personal` credential literal and evaluate `Action::ReadPersonal`
//! through the engine against the owner-attached `user` row; self-service
//! deletion gates on `update_personal` and evaluates `Action::UpdatePersonal`
//! (mirroring the Git SSH / Web Push personal lanes). Deleting a passkey —
//! own or another account's — additionally demands the same fresh primary
//! proof as TOTP disable and [`admin_reset_factors`] (stale sessions and
//! bearer PATs get the `428` challenge, never a bypass). Cross-user
//! deletion requires ordinary `user`-row RBAC (`Action::Delete`) plus the
//! `user:manage` credential literal; a caller without that authority sees
//! the same `404` an unknown id gets, so foreign and unknown rows are
//! indistinguishable.

use axum::{
    Json, Router,
    extract::{Extension, FromRequestParts, Path, Query, Request, State},
    http::{HeaderValue, StatusCode, header},
    middleware::{Next, from_fn},
    response::{IntoResponse, Response},
    routing::{delete, get, post},
};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tower_http::add_extension::AddExtensionLayer;
use uuid::Uuid;

use super::rate::MfaAttemptBudgets;

use crate::{
    ApiError, AppState,
    audit::event::{AuditAction, AuditEvent, AuditResource, AuditResourceType},
    authn::{
        AuthContext, AuthService,
        cookies::{self, PENDING_MFA_COOKIE},
        store::{
            Amr, AuthMethod, SCOPE_READ_PERSONAL, SCOPE_UPDATE_PERSONAL, SCOPE_USER_MANAGE,
            TokenRecord, UserRecord, UserStatus,
        },
        tokens,
    },
    authorization::{Action, Authorizer, Resource, resources},
    middleware::{ClientIp, csrf::SESSION_COOKIE},
};

use super::{
    AMR_PASSKEY_UV, MfaService, RECOVERY_CODE_COUNT, RequiredFactor, STEP_UP_WINDOW_SECS,
    recovery::{self, looks_like_recovery_code},
    stepup::{self, StepUpReason},
    store::{NewPasskey, PasskeyRecord, PasskeyView},
    totp,
    webauthn::{CeremonyKind, StoredCredential, WebauthnFailure},
};

/// Routes for the passkey/MFA module, self-contained on [`AppState`].
pub fn mfa_router(service: MfaService) -> Router<AppState> {
    Router::new()
        .route("/auth/mfa/status", get(mfa_status))
        .route("/auth/mfa/enroll", post(mfa_enroll))
        .route("/auth/mfa/verify", post(mfa_verify))
        .route("/auth/mfa/disable", post(mfa_disable))
        .route("/auth/mfa/factors/{user_id}", delete(admin_reset_factors))
        .route("/auth/mfa/passkey/begin", post(pending_passkey_begin))
        .route("/auth/mfa/passkey/finish", post(pending_passkey_finish))
        .route(
            "/auth/webauthn/passkeys",
            get(list_passkeys).post(register_passkey_begin),
        )
        .route(
            "/auth/webauthn/passkeys/finish",
            post(register_passkey_finish),
        )
        .route("/auth/webauthn/passkeys/{id}", delete(delete_passkey))
        .route("/auth/passkey/begin", post(login_begin))
        .route("/auth/passkey/finish", post(login_finish))
        .layer(AddExtensionLayer::new(service))
        .layer(AddExtensionLayer::new(MfaAttemptBudgets::new()))
        .layer(from_fn(no_store))
}

async fn no_store(request: Request, next: Next) -> Response {
    let mut response = next.run(request).await;
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
        .headers_mut()
        .insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    response
}

// ---------------------------------------------------------------------------
// Extractors and the route error type
// ---------------------------------------------------------------------------

/// Handler error that can also emit the module's raw-status responses (428
/// step-up challenges, 410 gone ceremonies) without a `libredev-common` code.
#[derive(Debug)]
pub enum RouteError {
    /// A standard envelope error.
    Api(ApiError),
    /// A hand-built response (step-up challenge or expired ceremony).
    Raw(Response),
}

impl From<ApiError> for RouteError {
    fn from(error: ApiError) -> Self {
        Self::Api(error)
    }
}

impl From<libredev_common::Error> for RouteError {
    fn from(error: libredev_common::Error) -> Self {
        Self::Api(error.into())
    }
}

impl From<crate::authn::store::StoreError> for RouteError {
    fn from(error: crate::authn::store::StoreError) -> Self {
        Self::Api(error.into())
    }
}

impl IntoResponse for RouteError {
    fn into_response(self) -> Response {
        match self {
            Self::Api(error) => error.into_response(),
            Self::Raw(response) => response,
        }
    }
}

impl FromRequestParts<AppState> for MfaService {
    type Rejection = ApiError;

    #[allow(clippy::unused_async_trait_impl)]
    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        _state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        parts.extensions.get::<Self>().cloned().ok_or_else(|| {
            ApiError::from(libredev_common::Error::internal(
                "MFA service is not mounted.",
            ))
        })
    }
}

fn cookie_value<'a>(parts: &'a axum::http::request::Parts, name: &str) -> Option<&'a str> {
    parts
        .headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(';'))
        .map(str::trim)
        .filter_map(|pair| pair.split_once('='))
        .find(|(found, _)| *found == name)
        .map(|(_, value)| value)
        .filter(|value| !value.is_empty())
}

fn bearer_present(parts: &axum::http::request::Parts) -> bool {
    parts
        .headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.to_ascii_lowercase().starts_with("bearer "))
}

fn unauthorized() -> ApiError {
    ApiError::from(libredev_common::Error::unauthorized(
        "Missing, expired, or invalid credentials.",
    ))
}

/// The 5-minute pending-MFA session from the `__Host-libredev_mfa` cookie.
///
/// A pending session is only ever carried by this cookie (the session cookie
/// is not minted until MFA completes), so the extractor never falls back to
/// bearer credentials. The token secret is verified exactly like
/// `require_session` does; only tokens flagged `pending_mfa` qualify.
#[derive(Clone)]
pub struct PendingMfa {
    /// The account authenticating.
    pub user: UserRecord,
    /// The pending session token.
    pub token: TokenRecord,
}

impl std::fmt::Debug for PendingMfa {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("PendingMfa")
            .field("user", &self.user)
            .field("token", &self.token)
            .finish()
    }
}

impl FromRequestParts<AppState> for PendingMfa {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let service = AuthService::from_request_parts(parts, state).await?;
        let Some(raw) = cookie_value(parts, PENDING_MFA_COOKIE) else {
            return Err(unauthorized());
        };
        let parsed = tokens::parse(raw).map_err(|_| unauthorized())?;
        if parsed.kind != "at" {
            return Err(unauthorized());
        }
        let record = service
            .store()
            .find_token_by_id(parsed.id)
            .await?
            .ok_or_else(unauthorized)?;
        if !record.pending_mfa
            || record.kind.token_type() != "at"
            || record.revoked_at.is_some()
            || record.expires_at <= Utc::now()
            || !service
                .tokens()
                .verify(parsed.secret, &record.hashed_secret)
        {
            return Err(unauthorized());
        }
        let user = service
            .store()
            .find_user_by_id(record.user_id)
            .await?
            .ok_or_else(unauthorized)?;
        if user.status == UserStatus::Suspended {
            return Err(unauthorized());
        }
        Ok(Self {
            user,
            token: record,
        })
    }
}

/// Either a completed session or a pending-MFA session. Both satisfy the
/// enrollment routes (a pending session is by construction a fresh first
/// factor); removal routes require [`MfaActor::Full`].
#[derive(Debug, Clone)]
pub enum MfaActor {
    /// A completed session with full `require_session` semantics.
    Full(AuthContext),
    /// A pending-MFA session with a fresh first factor.
    Pending(PendingMfa),
}

impl FromRequestParts<AppState> for MfaActor {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let presents_full = cookie_value(parts, SESSION_COOKIE).is_some() || bearer_present(parts);
        if presents_full {
            // Deliberately no fall-through to the pending path: a caller
            // presenting a broken session cookie gets a straight 401.
            return AuthContext::from_request_parts(parts, state)
                .await
                .map(Self::Full);
        }
        PendingMfa::from_request_parts(parts, state)
            .await
            .map(Self::Pending)
    }
}

impl MfaActor {
    /// The authenticated account.
    #[must_use]
    pub fn user(&self) -> &UserRecord {
        match self {
            Self::Full(context) => &context.user,
            Self::Pending(pending) => &pending.user,
        }
    }

    /// The user id of the authenticated account.
    #[must_use]
    pub fn user_id(&self) -> Uuid {
        self.user().id
    }

    /// Whether the actor arrived through the pending-MFA cookie.
    #[must_use]
    pub const fn is_pending(&self) -> bool {
        matches!(self, Self::Pending(_))
    }
}

// ---------------------------------------------------------------------------
// Status and TOTP enrollment
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize)]
struct MfaStatusView {
    totp_enabled: bool,
    totp_staged: bool,
    passkeys: usize,
    recovery_codes_remaining: usize,
    require_mfa: Option<String>,
    passkey_only_when_enrolled: bool,
}

/// Factor state for the calling account. A full session (cookie or bearer)
/// passes the personal-read gate first (see [`require_personal_mfa_read`]);
/// a pending-MFA session is fresh by construction and cookie-carried only
/// (the signup gate must be able to poll its own factor state), so the
/// pending arm keeps the pre-existing behavior untouched.
async fn mfa_status(
    State(state): State<AppState>,
    mfa: MfaService,
    actor: MfaActor,
) -> Result<Json<MfaStatusView>, ApiError> {
    if let MfaActor::Full(context) = &actor {
        require_personal_mfa_read(&state, context).await?;
    }
    let user_id = actor.user_id();
    let security = mfa.store().security(user_id).await?;
    let passkeys = mfa.store().count_passkeys(user_id).await?;
    let recovery_codes = mfa.store().count_active_recovery_codes(user_id).await?;
    Ok(Json(MfaStatusView {
        totp_enabled: security
            .as_ref()
            .is_some_and(|row| row.totp_enabled_at.is_some()),
        totp_staged: security
            .as_ref()
            .is_some_and(|row| !row.totp_secret.is_empty() && row.totp_enabled_at.is_none()),
        passkeys,
        recovery_codes_remaining: recovery_codes,
        require_mfa: mfa.settings().require_mfa.map(factor_name),
        passkey_only_when_enrolled: mfa.settings().passkey_only_when_enrolled,
    }))
}

#[derive(Serialize)]
struct EnrollResponse {
    otpauth_url: String,
    secret: String,
}

impl std::fmt::Debug for EnrollResponse {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("EnrollResponse")
            .field("otpauth_url", &"<redacted>")
            .field("secret", &"<redacted>")
            .finish()
    }
}

/// Stage a TOTP enrollment: generate the seed, store it sealed and
/// unconfirmed, and return the `otpauth://` material. Confirmation happens
/// at `POST /auth/mfa/verify`, which also mints recovery codes.
///
/// Allowed from a full session with a fresh first factor (otherwise `428`)
/// or from a pending-MFA session (fresh by construction), so a
/// `--require-mfa=totp` signup can enroll inside its own pending gate.
/// Staging is audited (identity only: the seed never leaves this response).
async fn mfa_enroll(
    State(state): State<AppState>,
    mfa: MfaService,
    actor: MfaActor,
) -> Result<Json<EnrollResponse>, RouteError> {
    require_step_up_or_pending(&mfa, &actor, StepUpReason::FactorEnrollment)?;
    let user = actor.user();
    let security = mfa.store().security(user.id).await?;
    if security
        .as_ref()
        .is_some_and(|row| row.totp_enabled_at.is_some())
    {
        return Err(libredev_common::Error::conflict(
            "An authenticator is already enrolled. Disable it first to replace it.",
        )
        .into());
    }
    let secret = totp::generate_secret();
    let url = totp::otpauth_url(&secret, &mfa.settings().rp_name, &user.email)?;
    let sealed = mfa.secret_box().seal(&secret).map_err(|e| {
        libredev_common::Error::internal("Could not protect the authenticator secret.")
            .with_detail(e)
    })?;
    mfa.store().stage_totp(user.id, &sealed).await?;
    audit_mfa(
        &state,
        totp_factor_event(AuditAction::Create, user.id, &user.username),
    )
    .await;
    Ok(Json(EnrollResponse {
        otpauth_url: url,
        secret,
    }))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct VerifyRequest {
    code: String,
}

#[derive(Debug, Serialize)]
struct VerifyResponse {
    #[serde(skip_serializing_if = "Option::is_none")]
    session_token: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    recovery_codes: Option<Vec<String>>,
}

/// Confirm a staged authenticator enrollment (full session), or complete a
/// pending-MFA session with a TOTP code or a single-use recovery code
/// (pending session, spec 10). Recovery codes are only accepted in pending
/// mode and never as an enrollment confirmation.
///
/// Every attempt (both code shapes) charges the shared verify budget before
/// any secret material is examined, so guessing answers 429 once the account
/// or the caller IP has spent 10 attempts in the current minute.
async fn mfa_verify(
    State(state): State<AppState>,
    mfa: MfaService,
    actor: MfaActor,
    Extension(budgets): Extension<MfaAttemptBudgets>,
    ClientIp(ip): ClientIp,
    body: Result<Json<VerifyRequest>, axum::extract::rejection::JsonRejection>,
) -> Result<Response, RouteError> {
    budgets.charge_verify(actor.user_id(), ip)?;
    let Json(request) =
        body.map_err(|_| libredev_common::Error::validation("Invalid verification request."))?;
    if totp::normalize_code(&request.code).is_some() {
        return verify_totp(&state, &mfa, actor, request.code).await;
    }
    if looks_like_recovery_code(&request.code) {
        return verify_recovery_code(&state, &mfa, actor, &request.code).await;
    }
    Err(libredev_common::Error::validation(
        "Provide a six-digit authenticator code or a recovery code.",
    )
    .into())
}

async fn verify_totp(
    state: &AppState,
    mfa: &MfaService,
    actor: MfaActor,
    code: String,
) -> Result<Response, RouteError> {
    let user = actor.user().clone();
    let security = mfa.store().security(user.id).await?;
    let Some(stored) = security.filter(|row| !row.totp_secret.is_empty()) else {
        return Err(
            libredev_common::Error::validation("No authenticator enrollment is pending.").into(),
        );
    };
    let secret = mfa.secret_box().open(&stored.totp_secret).map_err(|e| {
        libredev_common::Error::internal("Stored authenticator secret is unreadable.")
            .with_detail(e)
    })?;
    // TOTP windows read real system time; the module clock budgets ceremonies
    // and step-up only.
    let valid = totp::verify_code(&secret, &code, Utc::now().timestamp())?;
    // A code inside the 15-code used memory is refused like a wrong one.
    if !valid || mfa.redeem_totp_code(user.id, &code)? {
        return Err(libredev_common::Error::unauthorized("That code was not accepted.").into());
    }
    let first_confirmation = stored.totp_enabled_at.is_none();
    if first_confirmation {
        mfa.store().enable_totp(user.id, mfa.now()).await?;
        audit_mfa(
            state,
            totp_factor_event(AuditAction::Write, user.id, &user.username),
        )
        .await;
    }
    match actor {
        MfaActor::Pending(pending) => {
            finish_pending(state, mfa, &pending, Amr::OTP, first_confirmation).await
        }
        MfaActor::Full(_) => {
            if !first_confirmation {
                return Err(libredev_common::Error::validation(
                    "No authenticator enrollment is pending.",
                )
                .into());
            }
            let codes = mint_recovery_codes(state, mfa, user.id).await?;
            Ok(Json(VerifyResponse {
                session_token: None,
                recovery_codes: Some(codes),
            })
            .into_response())
        }
    }
}

async fn verify_recovery_code(
    state: &AppState,
    mfa: &MfaService,
    actor: MfaActor,
    code: &str,
) -> Result<Response, RouteError> {
    let MfaActor::Pending(pending) = actor else {
        return Err(libredev_common::Error::forbidden(
            "Recovery codes complete a pending sign-in; they are not a session step-up.",
        )
        .into());
    };
    let normalized = recovery::normalize(code).unwrap_or_default();
    let rows = mfa.store().active_recovery_codes(pending.user.id).await?;
    let Some(row) = rows
        .iter()
        .find(|row| mfa.recovery_hasher().matches(&normalized, &row.hashed_code))
    else {
        return Err(
            libredev_common::Error::unauthorized("That recovery code was not accepted.").into(),
        );
    };
    // Single use: only the call that flips `used_at` wins the race.
    let consumed = mfa.store().consume_recovery_code(row.id, mfa.now()).await?;
    if !consumed {
        return Err(
            libredev_common::Error::unauthorized("That recovery code was not accepted.").into(),
        );
    }
    // Completing with a recovery code also confirms a staged enrollment so
    // the account is never left half-enrolled; the spent set is replaced.
    let staged = mfa
        .store()
        .security(pending.user.id)
        .await?
        .is_some_and(|row| !row.totp_secret.is_empty() && row.totp_enabled_at.is_none());
    if staged {
        mfa.store().enable_totp(pending.user.id, mfa.now()).await?;
        audit_mfa(
            state,
            totp_factor_event(AuditAction::Write, pending.user.id, &pending.user.username),
        )
        .await;
    }
    finish_pending(state, mfa, &pending, Amr::OTP, staged).await
}

/// Disable the TOTP factor and burn every recovery code. Requires a full
/// session with a fresh first factor (spec 10: factor removal steps up);
/// a pending session is refused outright.
async fn mfa_disable(
    State(state): State<AppState>,
    mfa: MfaService,
    actor: MfaActor,
) -> Result<StatusCode, RouteError> {
    let MfaActor::Full(context) = &actor else {
        return Err(libredev_common::Error::unauthorized(
            "A completed session is required to remove a factor.",
        )
        .into());
    };
    require_step_up_or_pending(&mfa, &actor, StepUpReason::FactorRemoval)?;
    let user_id = context.user.id;
    mfa.store().clear_totp(user_id).await?;
    mfa.store().replace_recovery_codes(user_id, &[]).await?;
    mfa.forget_used_codes(user_id);
    audit_mfa(
        &state,
        totp_factor_event(AuditAction::Delete, user_id, &context.user.username),
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}

// ---------------------------------------------------------------------------
// Administrator factor recovery
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct FactorResetQuery {
    /// Also delete the account's passkeys; off by default so the common
    /// lost-authenticator recovery never strands a passwordless account.
    #[serde(default)]
    include_passkeys: bool,
}

#[derive(Debug, Serialize)]
struct FactorResetView {
    user_id: Uuid,
    totp_cleared: bool,
    recovery_codes_cleared: bool,
    passkeys_deleted: usize,
}

/// Owner-only recovery: wipe a user's stuck or lost second factors so the
/// account can pass the login gate again (enroll or complete with whatever
/// the reset policy allows). Mirrors `delete_passkey`'s posture: owners act
/// across accounts, and the call additionally requires a fresh primary
/// proof on the *admin's own* session (`428` with the step-up challenge
/// otherwise), so a stolen long-lived cookie cannot mass-reset factors.
///
/// The response carries only what was cleared; the event is audited with
/// identity and counts, never factor material. Passkeys ride an explicit
/// `?include_passkeys=true` because deleting them is the one action that
/// can lock a user out when their password is also lost.
async fn admin_reset_factors(
    State(state): State<AppState>,
    mfa: MfaService,
    auth: AuthContext,
    Path(user_id): Path<String>,
    Query(query): Query<FactorResetQuery>,
) -> Result<Json<FactorResetView>, RouteError> {
    if auth.user.role != crate::authn::store::Role::Owner {
        return Err(libredev_common::Error::forbidden(
            "Only owners can reset another account's factors.",
        )
        .into());
    }
    stepup::fresh_primary_proof(&auth.token, mfa.now(), super::step_up_window()).map_err(|_| {
        RouteError::Raw(stepup::step_up_response(
            StepUpReason::FactorRemoval,
            &step_up_methods(&mfa, &auth),
            STEP_UP_WINDOW_SECS,
        ))
    })?;
    // The lookup both answers 404 for unknown accounts (instead of silently
    // "succeeding" against a row that never existed) and supplies the audit
    // target name.
    let target = mfa
        .auth()
        .store()
        .find_user_by_id(
            Uuid::parse_str(user_id.as_str())
                .map_err(|_| ApiError::from(libredev_common::Error::not_found()))?,
        )
        .await?
        .ok_or_else(|| ApiError::from(libredev_common::Error::not_found()))?;
    let store = mfa.store();
    // Live TOTP means the seed is set and confirmed; a half-staged seed is
    // wiped by the same call and still counts as cleared.
    let totp_cleared = store
        .security(target.id)
        .await?
        .is_some_and(|row| !row.totp_secret.is_empty());
    store.clear_totp(target.id).await?;
    let recovery_cleared = store.count_active_recovery_codes(target.id).await? > 0;
    if recovery_cleared {
        store.replace_recovery_codes(target.id, &[]).await?;
    }
    // Belt and braces with the store's delete: clears the window between a
    // spent code and its sweep.
    mfa.forget_used_codes(target.id);
    let mut passkeys_deleted = 0usize;
    if query.include_passkeys {
        for passkey in store.list_passkeys(target.id).await? {
            store.delete_passkey(passkey.id).await?;
            passkeys_deleted += 1;
        }
    }
    let event = AuditEvent::background(
        AuditAction::Delete,
        AuditResource::new(
            AuditResourceType::Other("user_mfa_factors".to_owned()),
            target.id.to_string(),
        )
        .with_target(target.username.clone()),
    )
    .with_actor_id(auth.user.id)
    .with_deleted(true)
    .with_additional(json!({
        "totp_cleared": totp_cleared,
        "recovery_codes_cleared": recovery_cleared,
        "passkeys_deleted": passkeys_deleted,
    }));
    audit_mfa(&state, event).await;
    Ok(Json(FactorResetView {
        user_id: target.id,
        totp_cleared,
        recovery_codes_cleared: recovery_cleared,
        passkeys_deleted,
    }))
}

// ---------------------------------------------------------------------------
// Passkey registration (step-up gated)
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize)]
struct CeremonyResponse {
    challenge: Value,
    ceremony_id: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RegisterFinishRequest {
    ceremony_id: String,
    credential: Value,
    nickname: String,
    #[serde(default)]
    transports: Vec<String>,
}

/// The caller's own passkeys. Personal-read gate (see
/// [`require_personal_mfa_read`]): the `read_personal` credential literal
/// plus `Action::ReadPersonal` through the engine, so empty-scope and
/// generic-scope PATs fail closed while full-scope sessions and narrow
/// personal-read credentials keep working.
async fn list_passkeys(
    State(state): State<AppState>,
    auth: AuthContext,
    mfa: MfaService,
) -> Result<Json<Vec<PasskeyView>>, ApiError> {
    require_personal_mfa_read(&state, &auth).await?;
    let rows = mfa.store().list_passkeys(auth.user.id).await?;
    Ok(Json(rows.iter().map(PasskeyView::from).collect()))
}

/// Begin a passkey registration. Allowed from a full session with a fresh
/// first factor (otherwise `428` with a step-up challenge) or from a
/// pending-MFA session, whose first factor is fresh by construction.
async fn register_passkey_begin(
    mfa: MfaService,
    actor: MfaActor,
) -> Result<Json<CeremonyResponse>, RouteError> {
    require_step_up_or_pending(&mfa, &actor, StepUpReason::PasskeyEnrollment)?;
    let user = actor.user();
    mfa.check_ceremony(&user.id.to_string())?;
    mfa.require_passkey_capacity(user.id).await?;
    let existing = stored_credentials(mfa.clone(), user.id).await?;
    let begun = mfa
        .backend()
        .begin_registration(user.id, &user.username, &user.username, &existing)
        .await
        .map_err(webauthn_error)?;
    let ceremony_id = mfa
        .ceremonies()
        .put(
            CeremonyKind::Register,
            Some(user.id),
            actor.is_pending(),
            begun.state,
            mfa.now(),
        )
        .await?;
    Ok(Json(CeremonyResponse {
        challenge: begun.challenge,
        ceremony_id,
    }))
}

/// Finish a passkey registration: consume the ceremony state, verify the
/// registration with the backend, and persist the discoverable credential
/// under a required nickname.
async fn register_passkey_finish(
    State(state): State<AppState>,
    mfa: MfaService,
    actor: MfaActor,
    body: Result<Json<RegisterFinishRequest>, axum::extract::rejection::JsonRejection>,
) -> Result<(StatusCode, Json<PasskeyView>), RouteError> {
    require_step_up_or_pending(&mfa, &actor, StepUpReason::PasskeyEnrollment)?;
    let user = actor.user();
    mfa.check_ceremony(&user.id.to_string())?;
    let Json(request) = body
        .map_err(|_| libredev_common::Error::validation("Invalid passkey registration request."))?;
    let nickname = validate_nickname(&request.nickname)?;
    let transports = validate_transports(&request.transports, &request.credential)?;
    let state_value = mfa
        .ceremonies()
        .take(
            &request.ceremony_id,
            CeremonyKind::Register,
            Some(user.id),
            true,
            mfa.now(),
        )
        .await
        .map_err(webauthn_error)?;
    mfa.require_passkey_capacity(user.id).await?;
    let registered = mfa
        .backend()
        .finish_registration(state_value, request.credential.clone())
        .await
        .map_err(webauthn_error)?;
    let public_key = serde_json::to_vec(&registered.credential).map_err(|e| {
        libredev_common::Error::internal("Could not serialize the credential.").with_detail(e)
    })?;
    let record = mfa
        .store()
        .create_passkey(NewPasskey {
            user_id: user.id,
            credential_id: registered.credential_id,
            public_key,
            nickname,
            transports,
            // The backend only accepts registrations the client confirmed
            // as resident (`residentKey: "required"` at begin, a finish-time
            // residency policy), which is the credential class accepted by
            // usernameless login below.
            discoverable: true,
            sign_count: i64::from(registered.counter),
        })
        .await?;
    let event = AuditEvent::background(
        AuditAction::Create,
        AuditResource::new(
            AuditResourceType::Other("user_passkey".to_owned()),
            record.id.to_string(),
        )
        .with_target(record.nickname.clone()),
    )
    .with_actor_id(user.id);
    if let Err(error) = state.audit.record(&event).await {
        tracing::warn!(error = %error, "passkey registration audit failed");
    }
    Ok((StatusCode::CREATED, Json(PasskeyView::from(&record))))
}

/// Delete one's own passkey; administratively privileged owners may remove
/// another user's stuck or lost credential. Deletion is always audited.
///
/// Self-service: the `update_personal` credential literal plus
/// `Action::UpdatePersonal` against the owner-attached `user` row (the
/// resolve-layer self-service floor), then the same fresh primary proof TOTP
/// disable demands — a stale session or a bearer PAT (no primary `amr`
/// element) answers the existing `428` step-up challenge and the row is left
/// untouched, so no credential class bypasses the step-up that enrollment
/// and `mfa_disable` enforce.
///
/// Cross-user (recovery shape, mirroring [`admin_reset_factors`]): ordinary
/// `user`-row RBAC first (`Action::Delete` through the engine against the
/// concrete target row), then the `user:manage` credential literal, then the
/// fresh primary proof on the *actor's own* session. A caller the engine
/// refuses sees exactly the response an unknown id gets — foreign and
/// unknown rows stay indistinguishable — and refused proofs never reach the
/// delete.
async fn delete_passkey(
    State(state): State<AppState>,
    mfa: MfaService,
    auth: AuthContext,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, RouteError> {
    let Some(record) = mfa.store().find_passkey(id).await? else {
        return Err(libredev_common::Error::not_found().into());
    };
    let target = record.user_id;
    let authz = Authorizer::from_context(&state, &auth).await?;
    if target == auth.user.id {
        auth.require_scope(SCOPE_UPDATE_PERSONAL)?;
        authz.require(
            Action::UpdatePersonal,
            &Resource::new(resources::USER)
                .with_id(target)
                .with_owner(auth.user.id)
                .in_any_org(),
        )?;
    } else {
        // Fetch-then-authorize with the concrete target row attached: the
        // personal floor cannot fire for a foreign owner, and a
        // resource-allow-listed credential is pinned to its listed ids at
        // `Resource::scope_address`, so allow-lists fail closed here.
        let foreign = authz.decision(
            Action::Delete,
            &Resource::new(resources::USER).with_id(target).in_any_org(),
        );
        if foreign.is_deny() {
            // Uniform with the unknown-id 404 above: an unauthorized caller
            // cannot tell a foreign passkey from a missing one (spec 03:
            // denials must not leak which rows exist).
            tracing::debug!(
                actor = %auth.user.id,
                target = %target,
                "passkey deletion denied by user-row RBAC"
            );
            return Err(libredev_common::Error::not_found().into());
        }
        auth.require_scope(SCOPE_USER_MANAGE)?;
    }
    require_fresh_primary_proof(&mfa, &auth)?;
    if mfa.store().delete_passkey(id).await?.is_none() {
        return Err(libredev_common::Error::not_found().into());
    }
    let event = AuditEvent::background(
        AuditAction::Delete,
        AuditResource::new(
            AuditResourceType::Other("user_passkey".to_owned()),
            id.to_string(),
        )
        .with_target(record.nickname.clone()),
    )
    .with_actor_id(auth.user.id)
    .with_deleted(true)
    .with_additional(json!({
        // Identity facts only (no factor material): the owner row the key
        // hung off and whether this was a cross-account recovery delete.
        "owner_user_id": target.to_string(),
        "cross_user": target != auth.user.id,
    }));
    if let Err(error) = state.audit.record(&event).await {
        tracing::warn!(error = %error, "passkey deletion audit failed");
    }
    Ok(StatusCode::NO_CONTENT)
}

// ---------------------------------------------------------------------------
// Usernameless passkey login
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize)]
struct SessionTokenResponse {
    session_token: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AssertionRequest {
    ceremony_id: String,
    credential: Value,
}

/// Begin a usernameless login assertion (empty `allowCredentials`,
/// discoverable credentials only). Public, rate limited per caller.
async fn login_begin(
    mfa: MfaService,
    ClientIp(ip): ClientIp,
) -> Result<Json<CeremonyResponse>, RouteError> {
    mfa.check_ceremony(&ip.to_string())?;
    let begun = mfa.backend().begin_login().await.map_err(webauthn_error)?;
    let ceremony_id = mfa
        .ceremonies()
        .put(CeremonyKind::Login, None, false, begun.state, mfa.now())
        .await?;
    Ok(Json(CeremonyResponse {
        challenge: begun.challenge,
        ceremony_id,
    }))
}

/// Verify the discoverable assertion and mint a `passkey` session whose
/// `amr` records user verification (spec 10: `amr=webauthn+uv`).
async fn login_finish(
    mfa: MfaService,
    ClientIp(ip): ClientIp,
    body: Result<Json<AssertionRequest>, axum::extract::rejection::JsonRejection>,
) -> Result<Response, RouteError> {
    mfa.check_ceremony(&ip.to_string())?;
    let Json(request) =
        body.map_err(|_| libredev_common::Error::validation("Invalid passkey login request."))?;
    let state_value = mfa
        .ceremonies()
        .take(
            &request.ceremony_id,
            CeremonyKind::Login,
            None,
            true,
            mfa.now(),
        )
        .await
        .map_err(webauthn_error)?;
    let (user, _) = assert_with_passkey(&mfa, state_value, &request.credential).await?;
    let issued = mfa
        .auth()
        .issue_session(&user, AuthMethod::Passkey, AMR_PASSKEY_UV, false)
        .await?;
    let response = session_response(
        StatusCode::CREATED,
        SessionTokenResponse {
            session_token: issued.token.clone(),
        },
        &issued.token,
        issued.csrf_token.as_deref(),
    )?;
    Ok(response)
}

// ---------------------------------------------------------------------------
// Passkey as the pending-MFA second factor
// ---------------------------------------------------------------------------

async fn pending_passkey_begin(
    mfa: MfaService,
    pending: PendingMfa,
) -> Result<Json<CeremonyResponse>, RouteError> {
    mfa.check_ceremony(&pending.user.id.to_string())?;
    let begun = mfa.backend().begin_login().await.map_err(webauthn_error)?;
    let ceremony_id = mfa
        .ceremonies()
        .put(
            CeremonyKind::Login,
            Some(pending.user.id),
            true,
            begun.state,
            mfa.now(),
        )
        .await?;
    Ok(Json(CeremonyResponse {
        challenge: begun.challenge,
        ceremony_id,
    }))
}

async fn pending_passkey_finish(
    State(state): State<AppState>,
    mfa: MfaService,
    pending: PendingMfa,
    body: Result<Json<AssertionRequest>, axum::extract::rejection::JsonRejection>,
) -> Result<Response, RouteError> {
    mfa.check_ceremony(&pending.user.id.to_string())?;
    let Json(request) =
        body.map_err(|_| libredev_common::Error::validation("Invalid passkey request."))?;
    let state_value = mfa
        .ceremonies()
        .take(
            &request.ceremony_id,
            CeremonyKind::Login,
            Some(pending.user.id),
            true,
            mfa.now(),
        )
        .await
        .map_err(webauthn_error)?;
    let (user, _) = assert_with_passkey(&mfa, state_value, &request.credential).await?;
    if user.id != pending.user.id {
        // A passkey that does not prove *this* pending account is a failed
        // second factor, not an authorization failure. Answer with the
        // constant assertion rejection (like every other failed passkey
        // probe) so a pending session cannot use this route to test whether
        // a credential exists under some other account.
        return Err(passkey_unauthorized().into());
    }
    finish_pending(&state, &mfa, &pending, AMR_PASSKEY_UV, false).await
}

// ---------------------------------------------------------------------------
// Shared ceremony and session plumbing
// ---------------------------------------------------------------------------

/// Run one assertion ceremony to completion: identify the account from the
/// discoverable credential, verify the signature and user verification,
/// reject counter regressions, and stamp the row. Returns the account and
/// the passkey row used.
async fn assert_with_passkey(
    mfa: &MfaService,
    state_value: Value,
    credential: &Value,
) -> Result<(UserRecord, PasskeyRecord), RouteError> {
    let Some((user_id, credential_id)) = mfa
        .backend()
        .identify_login(credential)
        .await
        .map_err(webauthn_error)?
    else {
        return Err(passkey_unauthorized().into());
    };
    let user = mfa
        .auth()
        .store()
        .find_user_by_id(user_id)
        .await?
        .ok_or_else(passkey_unauthorized)?;
    if user.status == UserStatus::Suspended {
        return Err(passkey_unauthorized().into());
    }
    let passkey = mfa
        .store()
        .find_passkey_by_credential_id(&credential_id)
        .await?
        .ok_or_else(passkey_unauthorized)?;
    if passkey.user_id != user.id || !passkey.discoverable {
        return Err(passkey_unauthorized().into());
    }
    let stored = to_stored_credential(&passkey)?;
    let assertion = mfa
        .backend()
        .finish_login(state_value, credential.clone(), &stored)
        .await
        .map_err(webauthn_error)?;
    // WebAuthn requires rejecting counter regressions (possible cloned
    // credential). Zero counters are authenticators that do not report one.
    if stored.counter > 0 && assertion.counter <= stored.counter {
        return Err(passkey_unauthorized().into());
    }
    mfa.store()
        .touch_passkey(passkey.id, i64::from(assertion.counter))
        .await?;
    if user.status == UserStatus::Dormant {
        mfa.auth().store().reactivate_user(user.id).await?;
    }
    Ok((user, passkey))
}

/// Complete a pending session: revoke the pending token, optionally mint
/// recovery codes for a just-confirmed enrollment, issue the full session,
/// and swap the cookies (session + csrf set, pending-MFA cleared).
async fn finish_pending(
    state: &AppState,
    mfa: &MfaService,
    pending: &PendingMfa,
    added_amr: Amr,
    mint_codes: bool,
) -> Result<Response, RouteError> {
    let codes = if mint_codes {
        Some(mint_recovery_codes(state, mfa, pending.user.id).await?)
    } else {
        None
    };
    let issued = mfa.rotate_after_mfa(pending, added_amr).await?;
    let mut response = session_response(
        StatusCode::OK,
        VerifyResponse {
            session_token: Some(issued.token.clone()),
            recovery_codes: codes,
        },
        &issued.token,
        issued.csrf_token.as_deref(),
    )?;
    append_cookie(&mut response, &cookies::clear_mfa_cookie())?;
    Ok(response)
}

/// Mint the enrollment's recovery-code set and audit the generation. The
/// audit event carries the count only: display codes and their hashes never
/// leave this function (spec 03: audit rows hold no secret material).
async fn mint_recovery_codes(
    state: &AppState,
    mfa: &MfaService,
    user_id: Uuid,
) -> Result<Vec<String>, RouteError> {
    let (displays, hashed) = recovery::issue_set(mfa.recovery_hasher(), RECOVERY_CODE_COUNT)?;
    mfa.store().replace_recovery_codes(user_id, &hashed).await?;
    audit_mfa(
        state,
        AuditEvent::background(
            AuditAction::Create,
            AuditResource::new(
                AuditResourceType::Other("user_recovery_codes".to_owned()),
                user_id.to_string(),
            ),
        )
        .with_actor_id(user_id)
        .with_additional(json!({ "codes_issued": displays.len() })),
    )
    .await;
    Ok(displays)
}

/// One factor-lifecycle event for `user_id`. Carries identity only: the TOTP
/// seed, the `otpauth://` URI, recovery codes, and ceremony internals never
/// ride on an audit event (the repo's redaction precedent: identity fields
/// plus scrubbed additional context, never the secret itself).
fn totp_factor_event(action: AuditAction, user_id: Uuid, username: &str) -> AuditEvent {
    AuditEvent::background(
        action,
        AuditResource::new(
            AuditResourceType::Other("user_totp".to_owned()),
            user_id.to_string(),
        )
        .with_target(username),
    )
    .with_actor_id(user_id)
}

/// Best-effort audit recording: a broken audit sink warns but does not fail
/// an otherwise-succeeded factor transition (mirrors the passkey routes).
async fn audit_mfa(state: &AppState, event: AuditEvent) {
    if let Err(error) = state.audit.record(&event).await {
        tracing::warn!(error = %error, "mfa audit recording failed");
    }
}

async fn stored_credentials(
    mfa: MfaService,
    user_id: Uuid,
) -> Result<Vec<StoredCredential>, ApiError> {
    let rows = mfa.store().list_passkeys(user_id).await?;
    rows.iter().map(to_stored_credential).collect()
}

fn to_stored_credential(record: &PasskeyRecord) -> Result<StoredCredential, ApiError> {
    let credential = serde_json::from_slice(&record.public_key).map_err(|e| {
        libredev_common::Error::internal("Stored passkey credential is unreadable.").with_detail(e)
    })?;
    Ok(StoredCredential {
        user_id: record.user_id,
        credential_id: record.credential_id.clone(),
        credential,
        counter: u32::try_from(record.sign_count.max(0)).unwrap_or(u32::MAX),
    })
}

// ---------------------------------------------------------------------------
// Validation and error helpers
// ---------------------------------------------------------------------------

fn validate_nickname(input: &str) -> Result<String, libredev_common::Error> {
    let trimmed = input.trim();
    if trimmed.is_empty() || trimmed.chars().count() > 64 {
        return Err(libredev_common::Error::validation(
            "A passkey nickname (1 to 64 characters) is required.",
        ));
    }
    Ok(trimmed.to_owned())
}

fn validate_transports(
    requested: &[String],
    credential: &Value,
) -> Result<Vec<String>, libredev_common::Error> {
    const ALLOWED: &[&str] = &["usb", "nfc", "hybrid", "internal"];
    for transport in requested {
        if !ALLOWED.contains(&transport.as_str()) {
            return Err(libredev_common::Error::validation(format!(
                "Unknown transport {transport}; expected one of {}.",
                ALLOWED.join(", ")
            )));
        }
    }
    if !requested.is_empty() {
        return Ok(requested.to_vec());
    }
    // Fall back to what the authenticator reported at registration,
    // dropping anything outside the known set.
    Ok(credential
        .get("response")
        .and_then(|response| response.get("transports"))
        .and_then(Value::as_array)
        .map_or_else(Vec::new, |entries| {
            entries
                .iter()
                .filter_map(Value::as_str)
                .filter(|entry| ALLOWED.contains(entry))
                .map(str::to_owned)
                .collect()
        }))
}

/// The step-up-able routes: a full session must carry a fresh primary
/// proof, answered with a `428` challenge when it does not. A pending
/// session already is a fresh first factor.
fn require_step_up_or_pending(
    mfa: &MfaService,
    actor: &MfaActor,
    reason: StepUpReason,
) -> Result<(), RouteError> {
    match actor {
        MfaActor::Pending(_) => Ok(()),
        MfaActor::Full(context) => {
            stepup::fresh_primary_proof(&context.token, mfa.now(), super::step_up_window()).map_err(
                |_| {
                    RouteError::Raw(stepup::step_up_response(
                        reason,
                        &step_up_methods(mfa, context),
                        STEP_UP_WINDOW_SECS,
                    ))
                },
            )
        }
    }
}

/// Personal-read gate for the self-service MFA surfaces (status, passkey
/// listing): the narrow `read_personal` credential literal, then
/// `Action::ReadPersonal` through the engine against the caller's own
/// owner-attached `user` row (see `git_ssh::authorize_public` for the same
/// shape). The resolve-layer self-service floor carries ordinary members;
/// the engine still intersects the verdict with the credential's derived
/// scope, so an empty or unrelated PAT scope denies and a resource-
/// allow-listed credential is pinned to its listed ids (`fail closed` by
/// construction). Pending-MFA sessions never reach this: they are fresh
/// first factors carried only by the pending cookie, never by a bearer.
async fn require_personal_mfa_read(state: &AppState, auth: &AuthContext) -> Result<(), ApiError> {
    auth.require_scope(SCOPE_READ_PERSONAL)?;
    let authz = Authorizer::from_context(state, auth).await?;
    authz.require(
        Action::ReadPersonal,
        &Resource::new(resources::USER)
            .with_id(auth.user.id)
            .with_owner(auth.user.id)
            .in_any_org(),
    )
}

/// The factor-removal step-up: the same fresh primary proof
/// [`admin_reset_factors`] and `mfa_disable` demand, answered with the
/// existing `428` challenge carrying `StepUpReason::FactorRemoval`. Sessions
/// older than the window and bearer PATs (`amr` without a primary element)
/// fail here — never past it — and callers must treat the refusal as "the
/// factor is unchanged": this runs before any store mutation.
fn require_fresh_primary_proof(mfa: &MfaService, auth: &AuthContext) -> Result<(), RouteError> {
    stepup::fresh_primary_proof(&auth.token, mfa.now(), super::step_up_window()).map_err(|_| {
        RouteError::Raw(stepup::step_up_response(
            StepUpReason::FactorRemoval,
            &step_up_methods(mfa, auth),
            STEP_UP_WINDOW_SECS,
        ))
    })
}

/// Proofs a caller can present, derived from the account and policy shape.
fn step_up_methods(mfa: &MfaService, context: &AuthContext) -> Vec<&'static str> {
    let mut methods = Vec::new();
    match context.user.login_type {
        AuthMethod::Password => methods.push("password"),
        AuthMethod::Oidc => methods.push("oidc"),
        AuthMethod::Passkey | AuthMethod::Token | AuthMethod::None => {}
    }
    methods.push("passkey");
    if mfa.settings().require_mfa.is_some() {
        methods.push("totp");
    }
    methods
}

fn factor_name(factor: RequiredFactor) -> String {
    serde_json::to_value(factor)
        .ok()
        .and_then(|value| value.as_str().map(str::to_owned))
        .unwrap_or_else(|| "unknown".to_owned())
}

fn webauthn_error(failure: WebauthnFailure) -> RouteError {
    match failure {
        WebauthnFailure::CeremonyGone => RouteError::Raw(stepup::gone_response()),
        other => RouteError::Api(other.into_error().into()),
    }
}

fn passkey_unauthorized() -> ApiError {
    ApiError::from(libredev_common::Error::unauthorized(
        "That passkey response was rejected.",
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
