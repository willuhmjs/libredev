//! Verified account-email changes.
//!
//! Ordinary profile PATCHes never write `users.email`. This module owns the
//! separate, deliberately narrow workflow: a fresh LibreDev primary proof and
//! the appropriate authority authorize a request, a full-entropy challenge is
//! sent to the new address, and confirmation atomically changes the address,
//! revokes the target's API credentials, invalidates old recovery/challenge
//! state, and records audit plus its export outbox entry.
//!
//! The durable credential helpers live in `authn/account_credentials.rs`; no
//! rotation trait or boot assembly is changed here. If a deployment uses a
//! memory-only credential store, the workflow answers `UNAVAILABLE` rather
//! than pretending that a SQL revocation revoked an in-memory session.

use std::fmt;

use axum::{
    Json,
    extract::{Path, State, rejection::JsonRejection},
    http::{StatusCode, request::Parts},
    response::{IntoResponse, Response},
};
use chrono::{DateTime, Duration, Utc};
use libredev_notify::{Channel as _, Delivered, Method, SmtpChannel, SmtpChannelConfig};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest as _, Sha256};
use sqlx::{PgConnection, PgPool, Row as _};
use subtle::ConstantTimeEq as _;
use uuid::Uuid;

use crate::{
    ApiError, AppState,
    audit::{AuditAction, AuditEvent, AuditResource, AuditResourceType},
    authn::{
        AuthContext, AuthService, account_credentials,
        store::{AuthMethod, SCOPE_UPDATE_PERSONAL, SCOPE_USER_MANAGE},
        tokens,
    },
    authorization::{Action, Resource, resources},
    middleware::ClientIp,
    mfa::{self, stepup},
};

use super::{
    internal, not_found, pool, principal_action_allowed, store, user_snapshot, validation,
};

const CHALLENGE_LIFETIME_MINUTES: i64 = 15;
const RESEND_INTERVAL_MINUTES: i64 = 1;
const MAX_SEND_COUNT: i32 = 3;
const MAX_CHALLENGE_LEN: usize = 128;
const CHALLENGE_DOMAIN: &[u8] = b"libredev.verified-email-change.v1\0";

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct StartRequest {
    email: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ConfirmRequest {
    challenge_id: Uuid,
    challenge: String,
}

impl fmt::Debug for ConfirmRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ConfirmRequest")
            .field("challenge_id", &self.challenge_id)
            .field("challenge", &"<redacted>")
            .finish()
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ResendRequest {
    challenge_id: Uuid,
}

#[derive(Debug, Serialize)]
struct Accepted {
    challenge_id: Uuid,
    expires_at: DateTime<Utc>,
}

/// A step-up response carries the existing 428 challenge shape (including the
/// accepted proof methods), while all ordinary failures retain the standard
/// API envelope.
pub(crate) enum EmailChangeError {
    Api(ApiError),
    StepUp(Response),
}

impl From<ApiError> for EmailChangeError {
    fn from(error: ApiError) -> Self {
        Self::Api(error)
    }
}

impl IntoResponse for EmailChangeError {
    fn into_response(self) -> Response {
        match self {
            Self::Api(error) => error.into_response(),
            Self::StepUp(response) => response,
        }
    }
}

type EmailChangeResult<T> = Result<T, EmailChangeError>;

#[derive(Debug, Clone)]
struct TargetRow {
    username: String,
    email: String,
    status: String,
    login_type: String,
    is_service_account: bool,
}

#[derive(Clone)]
struct ChallengeRow {
    id: Uuid,
    initiated_by: Uuid,
    old_email: String,
    new_email: String,
    hashed_challenge: String,
    expires_at: DateTime<Utc>,
    used_at: Option<DateTime<Utc>>,
    last_sent_at: DateTime<Utc>,
    send_count: i32,
}

const TARGET_SELECT: &str = "SELECT username, email, status::text AS status, login_type, \
     is_service_account FROM users WHERE id = $1 AND deleted_at IS NULL";

fn target_from_row(row: sqlx::postgres::PgRow) -> Result<TargetRow, sqlx::Error> {
    Ok(TargetRow {
        username: row.try_get("username")?,
        email: row.try_get("email")?,
        status: row.try_get("status")?,
        login_type: row.try_get("login_type")?,
        is_service_account: row.try_get("is_service_account")?,
    })
}

async fn fetch_target(db: &PgPool, target: Uuid) -> Result<TargetRow, ApiError> {
    let row = sqlx::query(TARGET_SELECT)
        .bind(target)
        .fetch_optional(db)
        .await
        .map_err(|error| internal("fetch email-change target", &error))?
        .ok_or_else(not_found)?;
    target_from_row(row).map_err(|error| internal("decode email-change target", &error))
}

async fn lock_target(conn: &mut PgConnection, target: Uuid) -> Result<TargetRow, ApiError> {
    let row = sqlx::query(sqlx::AssertSqlSafe(format!("{TARGET_SELECT} FOR UPDATE")))
        .bind(target)
        .fetch_optional(&mut *conn)
        .await
        .map_err(|error| internal("lock email-change target", &error))?
        .ok_or_else(not_found)?;
    target_from_row(row).map_err(|error| internal("decode locked email-change target", &error))
}

async fn fetch_challenge(
    conn: &mut PgConnection,
    challenge_id: Uuid,
    target: Uuid,
) -> Result<ChallengeRow, ApiError> {
    let row = sqlx::query(
        "SELECT id, initiated_by, old_email, new_email, hashed_challenge, \
         expires_at, used_at, last_sent_at, send_count \
         FROM email_change_challenges WHERE id = $1 AND user_id = $2 FOR UPDATE",
    )
    .bind(challenge_id)
    .bind(target)
    .fetch_optional(&mut *conn)
    .await
    .map_err(|error| internal("fetch email-change challenge", &error))?
    .ok_or_else(invalid_challenge)?;
    Ok(ChallengeRow {
        id: row.try_get("id").map_err(|error| internal("decode challenge id", &error))?,
        initiated_by: row
            .try_get("initiated_by")
            .map_err(|error| internal("decode challenge initiator", &error))?,
        old_email: row
            .try_get("old_email")
            .map_err(|error| internal("decode challenge old email", &error))?,
        new_email: row
            .try_get("new_email")
            .map_err(|error| internal("decode challenge new email", &error))?,
        hashed_challenge: row
            .try_get("hashed_challenge")
            .map_err(|error| internal("decode challenge hash", &error))?,
        expires_at: row
            .try_get("expires_at")
            .map_err(|error| internal("decode challenge expiry", &error))?,
        used_at: row
            .try_get("used_at")
            .map_err(|error| internal("decode challenge use", &error))?,
        last_sent_at: row
            .try_get("last_sent_at")
            .map_err(|error| internal("decode challenge send time", &error))?,
        send_count: row
            .try_get("send_count")
            .map_err(|error| internal("decode challenge send count", &error))?,
    })
}

fn invalid_challenge() -> ApiError {
    ApiError::from(libredev_common::Error::forbidden(
        "That email-change challenge is invalid, expired, or already used.",
    ))
}

fn unavailable(message: &str) -> ApiError {
    ApiError::from(libredev_common::Error::unavailable(message))
}

fn conflict(message: &str) -> ApiError {
    ApiError::from(libredev_common::Error::conflict(message))
}

fn is_unique_violation(error: &sqlx::Error) -> bool {
    error
        .as_database_error()
        .is_some_and(|database| database.code().as_deref() == Some("23505"))
}

fn token_error(error: tokens::TokenError) -> ApiError {
    ApiError::from(
        libredev_common::Error::internal("Could not create an email-change challenge.")
            .with_detail(error.to_string()),
    )
}

/// Normalize to the lowercase form used by the existing case-insensitive
/// uniqueness indexes. The accepted grammar is intentionally the conservative
/// dot-atom form; quoted and internationalized addresses are not silently
/// rewritten into a different identity.
pub(crate) fn normalize_email(raw: &str) -> Result<String, String> {
    let email = raw.trim();
    if email.is_empty()
        || email.len() > 254
        || email
            .chars()
            .any(|character| character.is_whitespace() || character.is_control())
    {
        return Err("must be a valid email address".to_owned());
    }
    let mut parts = email.split('@');
    let (Some(local), Some(domain), None) = (parts.next(), parts.next(), parts.next()) else {
        return Err("must be a valid email address".to_owned());
    };
    if local.is_empty()
        || domain.is_empty()
        || local.len() > 64
        || domain.len() > 253
        || local.starts_with('.')
        || local.ends_with('.')
        || local.contains("..")
        || !local.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || b".!#$%&'*+/=?^_`{|}~-".contains(&byte)
        })
    {
        return Err("must be a valid email address".to_owned());
    }
    if domain.split('.').any(|label| {
        label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    }) {
        return Err("must be a valid email address".to_owned());
    }
    Ok(email.to_ascii_lowercase())
}

fn canonical_existing_email(email: &str) -> String {
    email.trim().to_lowercase()
}

fn hash_challenge(
    challenge_id: Uuid,
    user_id: Uuid,
    new_email: &str,
    challenge: &str,
) -> String {
    let mut hash = Sha256::new();
    hash.update(CHALLENGE_DOMAIN);
    hash.update(challenge_id.as_bytes());
    hash.update(user_id.as_bytes());
    hash.update(new_email.as_bytes());
    hash.update(challenge.as_bytes());
    hex::encode(hash.finalize())
}

fn json_body<T>(body: Result<Json<T>, JsonRejection>) -> EmailChangeResult<T> {
    body.map(|Json(body)| body)
        .map_err(|_| EmailChangeError::from(validation("body", "expected a JSON object")))
}

async fn resolve_target(
    state: &AppState,
    auth: &AuthContext,
    raw: &str,
) -> Result<Uuid, ApiError> {
    if raw == "me" {
        return Ok(auth.user.id);
    }
    store::resolve_user_id(pool(state)?, raw).await
}

fn email_change_authority_allows(is_self: bool, can_update: bool, is_site_owner: bool) -> bool {
    is_self || (can_update && is_site_owner)
}

async fn authorize_target(
    state: &AppState,
    authz: &crate::authorization::Authorizer,
    auth: &AuthContext,
    target: Uuid,
) -> Result<TargetRow, ApiError> {
    let db = pool(state)?;
    let row = fetch_target(db, target).await?;
    if row.is_service_account {
        return Err(validation("email", "email cannot be set for service accounts"));
    }
    if target == auth.user.id {
        // A bearer PAT cannot satisfy the fresh-primary-proof check below;
        // this scope check also preserves the existing personal-update ceiling
        // for any future step-up credential type.
        auth.require_scope(SCOPE_UPDATE_PERSONAL)?;
        authz.require(
            Action::UpdatePersonal,
            &Resource::new(resources::USER)
                .with_id(target)
                .with_owner(auth.user.id)
                .in_any_org(),
        )?;
        return Ok(row);
    }

    // Ordinary delegated user administrators may edit profile fields, but
    // redirecting recovery requires the stronger deployment-owner authority.
    auth.require_scope(SCOPE_USER_MANAGE)?;
    let can_update =
        principal_action_allowed(state, authz, target, resources::USER, Action::Update).await?;
    let is_site_owner = store::has_site_owner_role(db, auth.user.id).await?;
    if !email_change_authority_allows(false, can_update, is_site_owner) {
        return Err(ApiError::from(libredev_common::Error::forbidden(
            "Only a deployment owner with user-update authority can change another account's email address.",
        )));
    }
    Ok(row)
}

fn step_up_methods(state: &AppState, auth: &AuthContext) -> Vec<String> {
    let mut methods = Vec::new();
    match auth.user.login_type {
        AuthMethod::Password => methods.push("password".to_owned()),
        AuthMethod::Oidc => methods.push("oidc".to_owned()),
        AuthMethod::Passkey | AuthMethod::Token | AuthMethod::None => {}
    }
    methods.push("passkey".to_owned());
    if state
        .mfa
        .as_ref()
        .is_some_and(|service| service.settings().require_mfa.is_some())
    {
        methods.push("totp".to_owned());
    }
    methods
}

fn step_up_response(methods: Vec<String>) -> Response {
    let challenge = stepup::StepUpChallenge {
        reason: "email_change",
        methods,
        max_age_secs: mfa::STEP_UP_WINDOW_SECS,
    };
    (
        StatusCode::PRECONDITION_REQUIRED,
        Json(json!({
            "message": "Re-authenticate to change the account email address; your last sign-in is too old.",
            "code": "PRECONDITION_REQUIRED",
            "request_id": "",
            "challenge": challenge,
        })),
    )
        .into_response()
}

fn fresh_email_proof(token: &crate::authn::store::TokenRecord, now: DateTime<Utc>) -> bool {
    stepup::fresh_primary_proof(token, now, mfa::step_up_window()).is_ok()
}

fn require_recent(state: &AppState, auth: &AuthContext) -> EmailChangeResult<()> {
    let now = state.mfa.as_ref().map_or_else(Utc::now, |service| service.now());
    if !fresh_email_proof(&auth.token, now) {
        return Err(EmailChangeError::StepUp(step_up_response(step_up_methods(
            state, auth,
        ))));
    }
    Ok(())
}

fn require_durable(service: &AuthService) -> Result<(), ApiError> {
    if account_credentials::has_durable_store(service) {
        Ok(())
    } else {
        Err(unavailable(
            "Verified email changes require the durable authentication store.",
        ))
    }
}

fn require_delivery_configured(state: &AppState) -> Result<(), ApiError> {
    if state.config.smtp.is_some() {
        Ok(())
    } else {
        Err(unavailable(
            "Email delivery is not configured; no email change was made.",
        ))
    }
}

async fn ensure_email_available(
    db: &PgPool,
    target: Uuid,
    new_email: &str,
) -> Result<(), ApiError> {
    if store::find_taken_field(db, None, Some(new_email), target)
        .await?
        .is_some()
    {
        return Err(conflict("The email address is already in use."));
    }
    Ok(())
}

async fn ensure_email_available_tx(
    conn: &mut PgConnection,
    target: Uuid,
    new_email: &str,
) -> Result<(), ApiError> {
    let taken: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM users WHERE lower(email) = lower($1) \
         AND id <> $2 AND deleted_at IS NULL AND email <> '')",
    )
    .bind(new_email)
    .bind(target)
    .fetch_one(&mut *conn)
    .await
    .map_err(|error| internal("check email uniqueness", &error))?;
    if taken {
        return Err(conflict("The email address is already in use."));
    }
    Ok(())
}

fn challenge_context_valid(
    challenge: &ChallengeRow,
    current_email: &str,
    actor: Uuid,
    now: DateTime<Utc>,
) -> bool {
    challenge.initiated_by == actor
        && challenge.used_at.is_none()
        && challenge.expires_at > now
        && canonical_existing_email(&challenge.old_email)
            == canonical_existing_email(current_email)
}

fn check_challenge_context(
    challenge: &ChallengeRow,
    target: &TargetRow,
    auth: &AuthContext,
    now: DateTime<Utc>,
) -> EmailChangeResult<()> {
    if !challenge_context_valid(challenge, &target.email, auth.user.id, now) {
        return Err(invalid_challenge().into());
    }
    Ok(())
}

fn resend_count_allowed(challenge: &ChallengeRow) -> bool {
    challenge.send_count < MAX_SEND_COUNT
}

fn resend_interval_elapsed(challenge: &ChallengeRow, now: DateTime<Utc>) -> bool {
    now.signed_duration_since(challenge.last_sent_at)
        >= Duration::minutes(RESEND_INTERVAL_MINUTES)
}

/// Send one challenge through the existing SMTP transport. The unknown
/// notification-template name intentionally bypasses per-user notification
/// preferences while retaining the deployment-wide delivery gate. The payload
/// is used only for transport and is never logged by this module.
async fn deliver_challenge_for_user(
    state: &AppState,
    db: &PgPool,
    target_id: Uuid,
    target: &TargetRow,
    new_email: &str,
    challenge_id: Uuid,
    challenge: &str,
    expires_at: DateTime<Utc>,
) -> Result<(), ApiError> {
    let smtp = state.config.smtp.as_ref().ok_or_else(|| {
        unavailable("Email delivery is not configured; no email change was made.")
    })?;
    let channel_config = SmtpChannelConfig {
        host: smtp.host.clone(),
        port: smtp.port,
        username: smtp.username.clone(),
        password: smtp
            .password
            .as_ref()
            .map(|password| password.reveal().to_owned()),
        from: smtp.from.clone(),
        start_tls: smtp.start_tls,
        tls_server_name: smtp.tls_server_name.clone(),
        ca_file: smtp.ca_file.clone(),
    };
    // Same client-identity selection as the boot dispatcher
    // (`reports/smtp-client-certificate-authentication.md`): the pair loads
    // and validates through the shared `SmtpClientCertificatePair` seam so
    // this call site can never diverge from the dispatcher's identity. PEM
    // bytes stay inside the pair; `MtlsError` is static, credential-free
    // prose.
    let client_identity = libredev_notify::SmtpClientCertificatePair::from_optional_files(
        smtp.client_cert_file.as_deref(),
        smtp.client_key_file.as_deref(),
    )
    .map_err(|error| unavailable(&error.to_string()))?;
    let channel = match client_identity {
        Some(pair) => {
            pair.validate()
                .map_err(|error| unavailable(&error.to_string()))?;
            SmtpChannel::new_with_client_identity(
                libredev_notify::Store::new(db.clone()),
                channel_config,
                pair,
            )
        }
        None => SmtpChannel::new(libredev_notify::Store::new(db.clone()), channel_config),
    };
    let body = format!(
        "A request was made to change the email address for {} to {}.\n\n\
         Challenge ID: {}\nChallenge: {}\nExpires: {}\n\n\
         This challenge is single-use. If you did not request this change, ignore this message.\n",
        target.username,
        new_email,
        challenge_id,
        challenge,
        expires_at.to_rfc3339(),
    );
    let message = Delivered {
        id: challenge_id,
        user_id: target_id,
        method: Method::Smtp,
        targets: Vec::new(),
        payload: json!({
            "notification": { "name": "libredev-account-email-change" },
            "user": { "email": new_email },
            "title": "Verify your LibreDev email change",
            "body": body,
        }),
    };
    channel.deliver(&message).await.map_err(|_| {
        tracing::warn!(challenge_id = %challenge_id, "email-change delivery failed");
        unavailable("Email delivery failed; no email change was made.")
    })
}

async fn start_inner(
    state: &AppState,
    authz: &crate::authorization::Authorizer,
    service: &AuthService,
    auth: &AuthContext,
    ip: std::net::IpAddr,
    raw: &str,
    body: Result<Json<StartRequest>, JsonRejection>,
) -> EmailChangeResult<Accepted> {
    let request = json_body(body)?;
    let db = pool(state)?;
    let target = resolve_target(state, auth, raw).await?;
    let target_row = authorize_target(state, authz, auth, target).await?;
    require_recent(state, auth)?;
    require_durable(service)?;
    require_delivery_configured(state)?;
    service.check_otp_request(&format!("email-change-request:{ip}"))?;

    let new_email = normalize_email(&request.email)
        .map_err(|detail| validation("email", detail))?;
    if target_row.email.is_empty()
        || canonical_existing_email(&target_row.email) == new_email
    {
        return Err(validation(
            "email",
            "the new email address must differ from the current address",
        )
        .into());
    }
    ensure_email_available(db, target, &new_email).await?;

    let mut tx = db
        .begin()
        .await
        .map_err(|error| internal("begin email change", &error))?;
    let locked = lock_target(&mut *tx, target).await?;
    if canonical_existing_email(&locked.email) != canonical_existing_email(&target_row.email) {
        return Err(conflict("The account changed while the request was being prepared.").into());
    }
    // A new attempt supersedes every older unused challenge for this target.
    sqlx::query(
        "UPDATE email_change_challenges SET used_at = $2 \
         WHERE user_id = $1 AND used_at IS NULL",
    )
    .bind(target)
    .bind(Utc::now())
    .execute(&mut *tx)
    .await
    .map_err(|error| internal("supersede email-change challenges", &error))?;

    let challenge_id = Uuid::now_v7();
    let challenge = tokens::random_base64url::<32>().map_err(token_error)?;
    let expires_at = Utc::now() + Duration::minutes(CHALLENGE_LIFETIME_MINUTES);
    let hashed = hash_challenge(challenge_id, target, &new_email, &challenge);
    sqlx::query(
        "INSERT INTO email_change_challenges \
         (id, user_id, initiated_by, old_email, new_email, hashed_challenge, expires_at, \
          last_sent_at, send_count) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 1)",
    )
    .bind(challenge_id)
    .bind(target)
    .bind(auth.user.id)
    .bind(canonical_existing_email(&locked.email))
    .bind(&new_email)
    .bind(hashed)
    .bind(expires_at)
    .bind(Utc::now())
    .execute(&mut *tx)
    .await
    .map_err(|error| internal("insert email-change challenge", &error))?;

    // Delivery failure drops the transaction and therefore removes the pending
    // row as well as leaving users.email untouched.
    deliver_challenge_for_user(
        state,
        db,
        target,
        &locked,
        &new_email,
        challenge_id,
        &challenge,
        expires_at,
    )
    .await?;
    tx.commit()
        .await
        .map_err(|error| internal("commit email-change request", &error))?;
    Ok(Accepted {
        challenge_id,
        expires_at,
    })
}

pub(crate) async fn start(
    State(state): State<AppState>,
    authz: crate::authorization::Authorizer,
    service: AuthService,
    auth: AuthContext,
    ClientIp(ip): ClientIp,
    Path(raw): Path<String>,
    body: Result<Json<StartRequest>, JsonRejection>,
) -> Result<Response, EmailChangeError> {
    let accepted = start_inner(&state, &authz, &service, &auth, ip, &raw, body).await?;
    Ok((StatusCode::ACCEPTED, Json(accepted)).into_response())
}

async fn resend_inner(
    state: &AppState,
    authz: &crate::authorization::Authorizer,
    service: &AuthService,
    auth: &AuthContext,
    ip: std::net::IpAddr,
    raw: &str,
    body: Result<Json<ResendRequest>, JsonRejection>,
) -> EmailChangeResult<Accepted> {
    let request = json_body(body)?;
    let db = pool(state)?;
    let target = resolve_target(state, auth, raw).await?;
    let _target_row = authorize_target(state, authz, auth, target).await?;
    require_recent(state, auth)?;
    require_durable(service)?;
    require_delivery_configured(state)?;
    service.check_otp_request(&format!("email-change-request:{ip}"))?;

    let now = Utc::now();
    let mut tx = db
        .begin()
        .await
        .map_err(|error| internal("begin email-change resend", &error))?;
    let target_row = lock_target(&mut *tx, target).await?;
    let challenge = fetch_challenge(&mut *tx, request.challenge_id, target).await?;
    check_challenge_context(&challenge, &target_row, auth, now)?;
    let new_email = normalize_email(&challenge.new_email)
        .map_err(|detail| validation("email", detail))?;
    ensure_email_available_tx(&mut *tx, target, &new_email).await?;
    if !resend_count_allowed(&challenge) {
        return Err(ApiError::from(libredev_common::Error::rate_limited(
            "The email-change challenge has reached its resend limit.",
            Some(std::time::Duration::from_secs(60)),
        ))
        .into());
    }
    if !resend_interval_elapsed(&challenge, now) {
        return Err(ApiError::from(libredev_common::Error::rate_limited(
            "Wait before requesting another email-change challenge.",
            Some(std::time::Duration::from_secs(60)),
        ))
        .into());
    }

    let challenge_secret = tokens::random_base64url::<32>().map_err(token_error)?;
    let expires_at = now + Duration::minutes(CHALLENGE_LIFETIME_MINUTES);
    let hashed = hash_challenge(challenge.id, target, &new_email, &challenge_secret);
    let updated = sqlx::query(
        "UPDATE email_change_challenges SET hashed_challenge = $2, expires_at = $3, \
         last_sent_at = $4, send_count = send_count + 1 \
         WHERE id = $1 AND used_at IS NULL",
    )
    .bind(challenge.id)
    .bind(hashed)
    .bind(expires_at)
    .bind(now)
    .execute(&mut *tx)
    .await
    .map_err(|error| internal("rotate email-change challenge", &error))?
    .rows_affected();
    if updated != 1 {
        return Err(invalid_challenge().into());
    }
    deliver_challenge_for_user(
        state,
        db,
        target,
        &target_row,
        &new_email,
        challenge.id,
        &challenge_secret,
        expires_at,
    )
    .await?;
    tx.commit()
        .await
        .map_err(|error| internal("commit email-change resend", &error))?;
    Ok(Accepted {
        challenge_id: challenge.id,
        expires_at,
    })
}

pub(crate) async fn resend(
    State(state): State<AppState>,
    authz: crate::authorization::Authorizer,
    service: AuthService,
    auth: AuthContext,
    ClientIp(ip): ClientIp,
    Path(raw): Path<String>,
    body: Result<Json<ResendRequest>, JsonRejection>,
) -> Result<Response, EmailChangeError> {
    let accepted = resend_inner(&state, &authz, &service, &auth, ip, &raw, body).await?;
    Ok((StatusCode::ACCEPTED, Json(accepted)).into_response())
}

async fn record_email_audit(
    state: &AppState,
    conn: &mut PgConnection,
    event: &AuditEvent,
) -> Result<(), ApiError> {
    // Unlike record_audit_tx's compatibility fallback, this strict path must
    // never record standalone and then commit the email mutation separately.
    state.audit.record_tx(conn, event).await.map_err(|error| {
        ApiError::from(
            libredev_common::Error::internal("Audit recording failed.")
                .with_detail(error.to_string()),
        )
    })
}

async fn confirm_inner(
    state: &AppState,
    authz: &crate::authorization::Authorizer,
    service: &AuthService,
    auth: &AuthContext,
    parts: &Parts,
    ip: std::net::IpAddr,
    raw: &str,
    body: Result<Json<ConfirmRequest>, JsonRejection>,
) -> EmailChangeResult<()> {
    let request = json_body(body)?;
    if request.challenge.is_empty() || request.challenge.len() > MAX_CHALLENGE_LEN {
        return Err(invalid_challenge().into());
    }
    let db = pool(state)?;
    let target = resolve_target(state, auth, raw).await?;
    let _target_row = authorize_target(state, authz, auth, target).await?;
    require_recent(state, auth)?;
    require_durable(service)?;
    require_delivery_configured(state)?;
    service.check_otp_verification(&format!("email-change-verify:{ip}"))?;

    let now = Utc::now();
    let mut tx = db
        .begin()
        .await
        .map_err(|error| internal("begin email-change confirmation", &error))?;
    let before = lock_target(&mut *tx, target).await?;
    let challenge = fetch_challenge(&mut *tx, request.challenge_id, target).await?;
    check_challenge_context(&challenge, &before, auth, now)?;
    let actual_hash = hash_challenge(
        challenge.id,
        target,
        &challenge.new_email,
        &request.challenge,
    );
    if !bool::from(
        challenge
            .hashed_challenge
            .as_bytes()
            .ct_eq(actual_hash.as_bytes()),
    ) {
        return Err(invalid_challenge().into());
    }
    let new_email = normalize_email(&challenge.new_email)
        .map_err(|detail| validation("email", detail))?;
    if canonical_existing_email(&before.email) == new_email {
        return Err(invalid_challenge().into());
    }
    ensure_email_available_tx(&mut *tx, target, &new_email).await?;

    let updated = sqlx::query(
        "UPDATE users SET email = $2, updated_at = $3 \
         WHERE id = $1 AND deleted_at IS NULL AND lower(email) = lower($4) RETURNING id",
    )
    .bind(target)
    .bind(&new_email)
    .bind(now)
    .bind(&challenge.old_email)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|error| {
        if is_unique_violation(&error) {
            conflict("The email address is already in use.")
        } else {
            internal("update verified email", &error)
        }
    })?;
    if updated.is_none() {
        return Err(invalid_challenge().into());
    }

    // All of these writes share `tx` with the address update. In particular,
    // do not call AuthStore::revoke_all_for_user here: that would be a second,
    // non-atomic store operation and could leave a live credential behind.
    let revoked = account_credentials::revoke_all_for_user_tx(&mut *tx, target, now)
        .await
        .map_err(ApiError::from)?;
    let recovery_revoked =
        account_credentials::invalidate_password_recovery_tx(&mut *tx, target, now)
            .await
            .map_err(ApiError::from)?;
    sqlx::query(
        "UPDATE email_change_challenges SET used_at = $2 \
         WHERE user_id = $1 AND used_at IS NULL",
    )
    .bind(target)
    .bind(now)
    .execute(&mut *tx)
    .await
    .map_err(|error| internal("consume email-change challenges", &error))?;

    let event = AuditEvent::from_auth(
        parts,
        auth,
        AuditAction::Write,
        AuditResource::new(AuditResourceType::User, target.to_string())
            .with_target(before.username.clone()),
    )
    .with_optional_diff(
        Some(&user_snapshot(
            &before.username,
            &before.email,
            &before.status,
            &before.login_type,
        )),
        Some(&user_snapshot(
            &before.username,
            &new_email,
            &before.status,
            &before.login_type,
        )),
    )
    .with_additional(json!({
        "email_change": true,
        "challenge_id": challenge.id,
        "revoked_credentials": revoked,
        "revoked_recovery_challenges": recovery_revoked,
    }));
    record_email_audit(state, &mut *tx, &event).await?;
    tx.commit()
        .await
        .map_err(|error| internal("commit verified email change", &error))?;
    Ok(())
}

pub(crate) async fn confirm(
    State(state): State<AppState>,
    authz: crate::authorization::Authorizer,
    service: AuthService,
    auth: AuthContext,
    ClientIp(ip): ClientIp,
    parts: Parts,
    Path(raw): Path<String>,
    body: Result<Json<ConfirmRequest>, JsonRejection>,
) -> Result<Response, EmailChangeError> {
    confirm_inner(&state, &authz, &service, &auth, &parts, ip, &raw, body).await?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalization_is_conservative_and_case_insensitive() {
        assert_eq!(
            normalize_email("  Ada+Dev@Example.COM ").unwrap(),
            "ada+dev@example.com"
        );
        assert!(normalize_email("not-an-address").is_err());
        assert!(normalize_email("two@@example.com").is_err());
        assert!(normalize_email("ada@example..com").is_err());
        assert!(normalize_email("ada@example.com ").is_ok());
        assert!(normalize_email("ada smith@example.com").is_err());
    }

    #[test]
    fn challenge_hash_is_bound_and_plaintext_is_not_stored() {
        let id = Uuid::nil();
        let user = Uuid::from_u128(7);
        let first = hash_challenge(id, user, "new@example.com", "secret-one");
        let second = hash_challenge(id, user, "new@example.com", "secret-two");
        assert_ne!(first, second);
        assert_ne!(
            first,
            hash_challenge(id, user, "other@example.com", "secret-one")
        );
        assert!(!first.contains("secret-one"));
    }

    #[test]
    fn confirm_debug_redacts_challenge_material() {
        let request = ConfirmRequest {
            challenge_id: Uuid::nil(),
            challenge: "do-not-log-this".to_owned(),
        };
        let rendered = format!("{request:?}");
        assert!(rendered.contains("<redacted>"));
        assert!(!rendered.contains("do-not-log-this"));
    }

    #[test]
    fn delegated_admin_needs_both_owner_role_and_update_authority() {
        assert!(!email_change_authority_allows(false, true, false));
        assert!(!email_change_authority_allows(false, false, true));
        assert!(email_change_authority_allows(false, true, true));
        assert!(email_change_authority_allows(true, false, false));
    }

    fn fixed_now() -> DateTime<Utc> {
        DateTime::from_timestamp(1_766_150_400, 0).expect("fixed timestamp")
    }

    fn token(
        created_at: DateTime<Utc>,
        amr: crate::authn::store::Amr,
        method: AuthMethod,
    ) -> crate::authn::store::TokenRecord {
        crate::authn::store::TokenRecord {
            id: "token".to_owned(),
            user_id: Uuid::nil(),
            kind: crate::authn::store::TokenKind::Session,
            hashed_secret: String::new(),
            scopes: vec!["libredev:all".to_owned()],
            name: "session".to_owned(),
            created_at,
            lifetime_secs: 3600,
            last_used_at: None,
            last_used_ip: None,
            expires_at: created_at + Duration::hours(1),
            absolute_expires_at: None,
            auth_method: method,
            amr,
            revoked_at: None,
            csrf_token: None,
            pending_mfa: false,
        }
    }

    #[test]
    fn recent_proof_rejects_stale_and_token_only_credentials() {
        let now = fixed_now();
        let fresh = token(
            now - Duration::seconds(60),
            crate::authn::store::Amr::PWD,
            AuthMethod::Password,
        );
        assert!(fresh_email_proof(&fresh, now));
        let stale = token(
            now - Duration::seconds(601),
            crate::authn::store::Amr::PWD,
            AuthMethod::Password,
        );
        assert!(!fresh_email_proof(&stale, now));
        let pat = token(
            now - Duration::seconds(1),
            crate::authn::store::Amr::empty(),
            AuthMethod::Token,
        );
        assert!(!fresh_email_proof(&pat, now));
    }

    fn challenge(now: DateTime<Utc>) -> ChallengeRow {
        ChallengeRow {
            id: Uuid::nil(),
            initiated_by: Uuid::from_u128(1),
            old_email: "old@example.com".to_owned(),
            new_email: "new@example.com".to_owned(),
            hashed_challenge: "hash".to_owned(),
            expires_at: now + Duration::minutes(15),
            used_at: None,
            last_sent_at: now,
            send_count: 1,
        }
    }

    #[test]
    fn challenge_expiry_single_use_and_actor_are_enforced() {
        let now = fixed_now();
        let actor = Uuid::from_u128(1);
        let mut row = challenge(now);
        assert!(challenge_context_valid(&row, "old@example.com", actor, now));
        row.expires_at = now;
        assert!(!challenge_context_valid(&row, "old@example.com", actor, now));
        row = challenge(now);
        row.used_at = Some(now);
        assert!(!challenge_context_valid(&row, "old@example.com", actor, now));
        row = challenge(now);
        assert!(!challenge_context_valid(&row, "old@example.com", Uuid::from_u128(2), now));
        assert!(!challenge_context_valid(&row, "changed@example.com", actor, now));
    }

    #[test]
    fn resend_bounds_are_enforced() {
        let now = fixed_now();
        let mut row = challenge(now);
        assert!(!resend_interval_elapsed(&row, now));
        row.last_sent_at = now - Duration::minutes(1);
        assert!(resend_interval_elapsed(&row, now));
        row.send_count = MAX_SEND_COUNT;
        assert!(!resend_count_allowed(&row));
        row.send_count = MAX_SEND_COUNT - 1;
        assert!(resend_count_allowed(&row));
    }

    #[test]
    fn missing_delivery_configuration_is_honest() {
        let state = AppState::new(libredev_config::Deployment::default());
        let error = require_delivery_configured(&state).expect_err("SMTP must be absent");
        assert_eq!(error.status(), StatusCode::SERVICE_UNAVAILABLE);
    }
}
