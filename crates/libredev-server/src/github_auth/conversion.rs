//! Password-proved GitHub account conversion.
//!
//! Initiation authorizes exactly one browser flow. The five-minute cookie is
//! authenticated with a domain-separated HMAC key and carries the target,
//! expected verified email, GitHub issuer, registered callback, post-login
//! destination, initiator, and fresh OAuth state/nonce/PKCE verifier. It never
//! carries a password or a GitHub token. The callback must independently
//! verify GitHub's identity and email before the store binds anything.

use std::sync::Arc;

use axum::{
    Json,
    extract::{Extension, Path, State},
    http::{HeaderMap, HeaderValue, StatusCode, header, request::Parts},
    response::{IntoResponse, Response},
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest as _, Sha256};
use subtle::ConstantTimeEq;
use uuid::Uuid;

use crate::{
    ApiError, AppState,
    audit::{AuditAction, AuditEvent, AuditResource, AuditResourceType},
    authn::{
        AuthContext, AuthService,
        passwords::MAX_PASSWORD_LEN,
        store::{AuthMethod, Role, TokenKind, UserRecord, UserStatus},
    },
    authorization::{Action, Authorizer, Resource, resources},
};

use super::{GithubAuthService, flow};

/// Browser-only conversion authorization. `__Host-` requires Path=/, Secure,
/// and no Domain attribute; `HttpOnly` keeps it away from page script.
pub const CONVERSION_COOKIE: &str = "__Host-libredev_github_convert";
pub const CONVERSION_TTL_SECS: i64 = 300;
pub const STATE_PREFIX: &str = "github-convert:";

const KEY_DOMAIN: &[u8] = b"libredev/github-account-conversion/v1";

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ConversionError {
    #[error("entropy source failed: {0}")]
    Entropy(String),
    #[error("conversion state is malformed")]
    Malformed,
    #[error("conversion state failed authentication")]
    Tampered,
    #[error("conversion state is expired")]
    Expired,
    #[error("conversion state does not match this flow")]
    Mismatch,
}

/// Signed claims needed by login and callback. Random OAuth values are
/// redacted from Debug just like passwords and provider tokens.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConversionState {
    pub state: String,
    pub nonce: String,
    pub verifier: String,
    pub user_id: Uuid,
    pub email: String,
    pub issuer: String,
    /// Registered GitHub callback URL, not the post-login destination.
    pub deployment: String,
    /// Sanitized same-origin destination after conversion.
    pub redirect: String,
    pub initiator_id: Uuid,
    pub admin_initiated: bool,
    pub iat: i64,
    pub exp: i64,
}

impl std::fmt::Debug for ConversionState {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ConversionState")
            .field("state", &"<redacted>")
            .field("nonce", &"<redacted>")
            .field("verifier", &"<redacted>")
            .field("user_id", &self.user_id)
            .field("email", &self.email)
            .field("issuer", &self.issuer)
            .field("deployment", &self.deployment)
            .field("redirect", &self.redirect)
            .field("initiator_id", &self.initiator_id)
            .field("admin_initiated", &self.admin_initiated)
            .field("iat", &self.iat)
            .field("exp", &self.exp)
            .finish()
    }
}

impl ConversionState {
    /// Mint fresh random OAuth values and bind them to one conversion.
    ///
    /// # Errors
    ///
    /// Returns an entropy error if the operating-system random source fails.
    pub fn new(
        user: &UserRecord,
        issuer: &str,
        deployment: &str,
        redirect: &str,
        initiator_id: Uuid,
        admin_initiated: bool,
        now: DateTime<Utc>,
    ) -> Result<Self, ConversionError> {
        let random = flow::FlowState::new(redirect, now)
            .map_err(|error| ConversionError::Entropy(error.to_string()))?;
        Ok(Self {
            state: format!("{STATE_PREFIX}{}", random.state),
            nonce: random.nonce,
            verifier: random.verifier,
            user_id: user.id,
            email: user.email.trim().to_lowercase(),
            issuer: issuer.to_owned(),
            deployment: deployment.to_owned(),
            redirect: random.redirect,
            initiator_id,
            admin_initiated,
            iat: now.timestamp(),
            exp: (now + ChronoDuration::seconds(CONVERSION_TTL_SECS)).timestamp(),
        })
    }

    #[must_use]
    pub fn expires_at(&self) -> DateTime<Utc> {
        DateTime::from_timestamp(self.exp, 0).unwrap_or_else(Utc::now)
    }

    /// The callback also compares these values with the independently sealed
    /// browser flow. Hashing makes the comparisons length-independent.
    #[must_use]
    pub fn matches_flow(&self, flow: &flow::FlowState) -> bool {
        secret_eq(&self.state, &flow.state)
            && secret_eq(&self.nonce, &flow.nonce)
            && secret_eq(&self.verifier, &flow.verifier)
            && self.redirect == flow.redirect
    }
}

fn secret_eq(left: &str, right: &str) -> bool {
    let left = Sha256::digest(left.as_bytes());
    let right = Sha256::digest(right.as_bytes());
    bool::from(left.ct_eq(&right))
}

/// Canonical conversion state shape, used to keep conversion traffic out of
/// ordinary GitHub login state handling.
#[must_use]
pub fn is_conversion_state(value: &str) -> bool {
    value.strip_prefix(STATE_PREFIX).is_some_and(|random| {
        random.len() == 43
            && random
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    })
}

/// Include malformed conversion-prefixed values so they fail closed instead
/// of being interpreted as an ordinary login.
#[must_use]
pub fn has_conversion_prefix(value: &str) -> bool {
    value.starts_with(STATE_PREFIX)
}

/// Derive a GitHub-conversion key without reusing the ordinary flow MAC key.
#[must_use]
pub fn conversion_key(flow_key: &[u8]) -> Vec<u8> {
    <Hmac<Sha256> as KeyInit>::new_from_slice(flow_key)
        .expect("HMAC accepts keys of any length")
        .chain_update(KEY_DOMAIN)
        .finalize()
        .into_bytes()
        .to_vec()
}

/// Authenticate a conversion payload as `base64url(json).mac`.
///
/// # Errors
///
/// Returns a serialization error if the payload cannot be encoded.
pub fn encode_state(key: &[u8], state: &ConversionState) -> Result<String, ConversionError> {
    let json = serde_json::to_vec(state).map_err(|_| ConversionError::Malformed)?;
    let body = URL_SAFE_NO_PAD.encode(json);
    let mac = state_mac(key, body.as_bytes());
    Ok(format!("{body}.{}", URL_SAFE_NO_PAD.encode(mac)))
}

/// Verify structure, MAC, lifetime, and the flow/deployment binding.
///
/// # Errors
///
/// Returns malformed, tampered, expired, or mismatched state as appropriate.
pub fn decode_state(
    key: &[u8],
    value: &str,
    now: DateTime<Utc>,
    expected_state: &str,
    issuer: &str,
    deployment: &str,
) -> Result<ConversionState, ConversionError> {
    let (body, mac) = value.rsplit_once('.').ok_or(ConversionError::Malformed)?;
    let presented = URL_SAFE_NO_PAD
        .decode(mac)
        .map_err(|_| ConversionError::Tampered)?;
    let expected = state_mac(key, body.as_bytes());
    if !bool::from(presented.ct_eq(&expected)) {
        return Err(ConversionError::Tampered);
    }
    let json = URL_SAFE_NO_PAD
        .decode(body)
        .map_err(|_| ConversionError::Malformed)?;
    let state: ConversionState =
        serde_json::from_slice(&json).map_err(|_| ConversionError::Malformed)?;
    if !is_conversion_state(&state.state)
        || !valid_random(&state.nonce, 43)
        || !valid_random(&state.verifier, 64)
        || state.email.is_empty()
        || state.email != state.email.trim().to_lowercase()
        || state.issuer.is_empty()
        || state.deployment.is_empty()
        || state.redirect.is_empty()
        || crate::oidc::flow::sanitize_redirect(&state.redirect) != state.redirect
        || state.user_id.is_nil()
        || state.initiator_id.is_nil()
        || state.exp <= state.iat
        || state.exp.saturating_sub(state.iat) > CONVERSION_TTL_SECS
    {
        return Err(ConversionError::Malformed);
    }
    if now.timestamp() >= state.exp {
        return Err(ConversionError::Expired);
    }
    if now.timestamp() < state.iat.saturating_sub(1) {
        return Err(ConversionError::Mismatch);
    }
    if !secret_eq(&state.state, expected_state)
        || state.issuer != issuer
        || state.deployment != deployment
    {
        return Err(ConversionError::Mismatch);
    }
    Ok(state)
}

fn valid_random(value: &str, length: usize) -> bool {
    value.len() == length
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

/// Read and verify the conversion cookie for one GitHub callback.
///
/// # Errors
///
/// Returns an error when the cookie is absent, invalid, expired, or bound to
/// another state, issuer, or deployment.
pub fn read_state(
    flow_key: &[u8],
    headers: &HeaderMap,
    now: DateTime<Utc>,
    expected_state: &str,
    issuer: &str,
    deployment: &str,
) -> Result<ConversionState, ConversionError> {
    let value = read_cookie(headers, CONVERSION_COOKIE).ok_or(ConversionError::Malformed)?;
    decode_state(
        &conversion_key(flow_key),
        &value,
        now,
        expected_state,
        issuer,
        deployment,
    )
}

#[must_use]
pub fn conversion_cookie(value: &str) -> String {
    format!(
        "{CONVERSION_COOKIE}={value}; Path=/; Max-Age={CONVERSION_TTL_SECS}; Secure; HttpOnly; SameSite=Lax"
    )
}

#[must_use]
pub fn clear_conversion_cookie() -> String {
    format!("{CONVERSION_COOKIE}=; Path=/; Max-Age=0; Secure; HttpOnly; SameSite=Lax")
}

fn read_cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(';'))
        .map(str::trim)
        .find_map(|pair| pair.strip_prefix(&format!("{name}=")))
        .map(str::to_owned)
}

fn state_mac(key: &[u8], body: &[u8]) -> Vec<u8> {
    <Hmac<Sha256> as KeyInit>::new_from_slice(key)
        .expect("HMAC accepts keys of any length")
        .chain_update(body)
        .finalize()
        .into_bytes()
        .to_vec()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConvertRequest {
    /// Required for self-service conversion. Owner recovery of another user
    /// deliberately does not require a second password proof.
    pub password: Option<String>,
    pub redirect: Option<String>,
}

impl std::fmt::Debug for ConvertRequest {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ConvertRequest")
            .field("password", &self.password.as_ref().map(|_| "<redacted>"))
            .field("redirect", &self.redirect)
            .finish()
    }
}

#[derive(Serialize)]
pub struct ConvertResponse {
    pub state: String,
    pub expires_at: DateTime<Utc>,
    pub login_url: String,
    pub user_id: Uuid,
    pub admin_initiated: bool,
}

/// `POST /users/{user}/github/convert`: begin a self-service conversion or an
/// owner-authorized recovery conversion. This route only initiates; it never
/// binds an identity by itself.
///
/// # Errors
///
/// Returns authentication, password, RBAC, validation, audit, or signing
/// failures without issuing a conversion cookie.
pub async fn convert(
    State(state): State<AppState>,
    Extension(service): Extension<Arc<GithubAuthService>>,
    auth_service: AuthService,
    auth: AuthContext,
    Path(raw): Path<String>,
    parts: Parts,
    Json(body): Json<ConvertRequest>,
) -> Result<Response, ApiError> {
    if auth.user.status != UserStatus::Active {
        return Err(forbidden("Your account must be active to link GitHub."));
    }
    let (target, is_self) = resolve_target(&service, &auth, &raw).await?;
    let admin_initiated = !is_self;
    if admin_initiated {
        require_owner_recovery(&state, &auth, &target).await?;
    } else {
        if auth.token.kind != TokenKind::Session {
            return Err(forbidden(
                "An active signed-in session is required to link your own GitHub account.",
            ));
        }
        auth_service.check_login(&auth.user.id.to_string())?;
        verify_current_password(&auth_service, &target, body.password.as_deref())?;
    }
    if target.login_type != AuthMethod::Password || target.hashed_password.is_empty() {
        return Err(forbidden(
            "This account does not have password authentication available for conversion.",
        ));
    }
    if target.email.trim().is_empty() {
        return Err(forbidden(
            "This account must have an email address before it can be linked to GitHub.",
        ));
    }
    if target.status != UserStatus::Active {
        return Err(forbidden(
            "This account must be active before it can be linked to GitHub.",
        ));
    }

    let now = Utc::now();
    let settings = service.settings();
    let conversion = ConversionState::new(
        &target,
        &service.provider().issuer(),
        &settings.redirect_url,
        body.redirect.as_deref().unwrap_or("/"),
        auth.user.id,
        admin_initiated,
        now,
    )
    .map_err(|error| internal("Could not start GitHub account linking.", error))?;
    let cookie_value = encode_state(&conversion_key(&settings.flow_cookie_key), &conversion)
        .map_err(|error| internal("Could not start GitHub account linking.", error))?;
    let query = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("convert", &conversion.state)
        .finish();
    let login_url = format!("/api/v1/auth/github/login?{query}");

    let event = AuditEvent::from_auth(
        &parts,
        &auth,
        AuditAction::Write,
        AuditResource::new(AuditResourceType::User, target.id.to_string())
            .with_target(target.username.clone()),
    )
    .with_additional(json!({
        "github_conversion": "started",
        "target_user_id": target.id,
        "initiator_id": auth.user.id,
        "admin_initiated": admin_initiated,
        "issuer": conversion.issuer,
        "expires_at": conversion.exp,
    }));
    state
        .audit
        .record(&event)
        .await
        .map_err(|error| internal("Could not record GitHub account-linking audit.", error))?;

    let response_body = ConvertResponse {
        state: conversion.state.clone(),
        expires_at: conversion.expires_at(),
        login_url,
        user_id: target.id,
        admin_initiated,
    };
    let mut response = (StatusCode::CREATED, Json(response_body)).into_response();
    let cookie = HeaderValue::from_str(&conversion_cookie(&cookie_value))
        .map_err(|error| internal("Could not set the GitHub account-linking cookie.", error))?;
    response.headers_mut().append(header::SET_COOKIE, cookie);
    Ok(response)
}

async fn resolve_target(
    service: &GithubAuthService,
    auth: &AuthContext,
    raw: &str,
) -> Result<(UserRecord, bool), ApiError> {
    let raw = raw.trim();
    if raw.eq_ignore_ascii_case("me")
        || raw == auth.user.id.to_string()
        || raw == auth.user.username
    {
        return Ok((auth.user.clone(), true));
    }
    let target = if let Ok(id) = Uuid::parse_str(raw) {
        service.store().find_user_by_id(id).await?
    } else {
        service.store().find_user_by_username(raw).await?
    };
    let target = target.ok_or_else(|| ApiError::from(libredev_common::Error::not_found()))?;
    Ok((target, false))
}

fn verify_current_password(
    service: &AuthService,
    target: &UserRecord,
    password: Option<&str>,
) -> Result<(), ApiError> {
    let password = password.ok_or_else(|| {
        ApiError::from(
            libredev_common::Error::validation("Invalid request body.")
                .with_validation("password", "the current password is required"),
        )
    })?;
    if password.len() > MAX_PASSWORD_LEN
        || !service
            .passwords()
            .verify(password, &target.hashed_password)
    {
        return Err(forbidden("The provided password is incorrect."));
    }
    Ok(())
}

/// Recovery needs both the durable site-owner assignment and the ordinary
/// user-update decision (including any credential-scope intersection).
async fn require_owner_recovery(
    state: &AppState,
    auth: &AuthContext,
    target: &UserRecord,
) -> Result<(), ApiError> {
    let is_owner = match state.db.as_ref() {
        Some(db) => crate::users::store::has_site_owner_role(db, auth.user.id).await?,
        None => auth.user.role == Role::Owner,
    };
    if !is_owner {
        return Err(forbidden(
            "Only a deployment owner can recover another user's GitHub link.",
        ));
    }
    let authorizer = Authorizer::from_context(state, auth).await?;
    authorizer.require(
        Action::Update,
        &Resource::new(resources::USER)
            .with_id(target.id)
            .in_any_org(),
    )?;
    Ok(())
}

fn forbidden(message: &str) -> ApiError {
    ApiError::from(libredev_common::Error::forbidden(message))
}

fn internal(message: &str, error: impl std::fmt::Display) -> ApiError {
    ApiError::from(libredev_common::Error::internal(message).with_detail(error.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn user() -> UserRecord {
        UserRecord {
            id: Uuid::new_v4(),
            email: "Alice@Example.com".to_owned(),
            username: "alice".to_owned(),
            hashed_password: "not-a-password".to_owned(),
            login_type: AuthMethod::Password,
            role: Role::Member,
            status: UserStatus::Active,
            created_at: Utc::now(),
            hashed_otp: None,
            otp_expires_at: None,
        }
    }

    fn state(user: &UserRecord, now: DateTime<Utc>) -> ConversionState {
        ConversionState::new(
            user,
            "https://api.github.com",
            "https://libredev.test/api/v1/auth/github/callback",
            "/security",
            user.id,
            false,
            now,
        )
        .expect("conversion state")
    }

    #[test]
    fn sealed_state_round_trips_without_exposing_random_values() {
        let user = user();
        let now = Utc::now();
        let state = state(&user, now);
        let key = conversion_key(b"flow-key");
        let encoded = encode_state(&key, &state).expect("encode");
        let decoded = decode_state(
            &key,
            &encoded,
            now,
            &state.state,
            &state.issuer,
            &state.deployment,
        )
        .expect("decode");
        assert_eq!(decoded, state);
        assert_eq!(decoded.email, "alice@example.com");
        let debug = format!("{decoded:?}");
        assert!(!debug.contains(&state.state));
        assert!(!debug.contains(&state.nonce));
        assert!(!debug.contains(&state.verifier));
        assert!(!debug.contains("not-a-password"));
    }

    #[test]
    fn sealed_state_rejects_tampering_expiry_and_wrong_flow() {
        let user = user();
        let now = Utc::now();
        let state = state(&user, now);
        let key = conversion_key(b"flow-key");
        let encoded = encode_state(&key, &state).expect("encode");
        let (body, mac) = encoded.rsplit_once('.').expect("mac");
        assert_eq!(
            decode_state(
                &key,
                &format!("{body}.{}", URL_SAFE_NO_PAD.encode(b"forged")),
                now,
                &state.state,
                &state.issuer,
                &state.deployment,
            ),
            Err(ConversionError::Tampered)
        );
        assert_eq!(
            decode_state(
                &key,
                &encoded,
                now + ChronoDuration::seconds(CONVERSION_TTL_SECS),
                &state.state,
                &state.issuer,
                &state.deployment,
            ),
            Err(ConversionError::Expired)
        );
        assert_eq!(
            decode_state(
                &key,
                &encoded,
                now,
                "github-convert:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                &state.issuer,
                &state.deployment,
            ),
            Err(ConversionError::Mismatch)
        );
        let _ = mac;
    }
}
