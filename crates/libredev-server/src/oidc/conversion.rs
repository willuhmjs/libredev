//! Short-lived, signed OIDC account-linking state.
//!
//! Initiation proves the current password for a self-service conversion. A
//! site owner may instead initiate a conversion for another user only after
//! both the durable site-owner check and the normal user-update RBAC check
//! pass. The signed cookie binds the target user, expected email, provider,
//! deployment, initiator, and a random state value. The callback must still
//! verify the identity provider token and bind the identity itself; possession of this
//! cookie is never sufficient to link an account.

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

use super::{OidcService, flow};

/// Browser cookie carrying the signed conversion authorization.
pub const CONVERSION_COOKIE: &str = "__Host-libredev_oidc_convert";
/// Conversion authorization lifetime, matching Coder's five-minute window.
pub const CONVERSION_TTL_SECS: i64 = 300;
/// Prefix used to distinguish a conversion state from an ordinary OIDC state.
pub const STATE_PREFIX: &str = "oidc-convert:";

const KEY_DOMAIN: &[u8] = b"libredev/oidc-account-conversion/v1";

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

/// Signed claims needed by the callback. No password or identity provider
/// token is stored.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConversionState {
    pub state: String,
    pub user_id: Uuid,
    pub email: String,
    pub issuer: String,
    pub deployment: String,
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
            .field("user_id", &self.user_id)
            .field("email", &self.email)
            .field("issuer", &self.issuer)
            .field("deployment", &self.deployment)
            .field("initiator_id", &self.initiator_id)
            .field("admin_initiated", &self.admin_initiated)
            .field("iat", &self.iat)
            .field("exp", &self.exp)
            .finish()
    }
}

impl ConversionState {
    /// Create a fresh state for `user`, authorized by `initiator_id`.
    ///
    /// # Errors
    ///
    /// Returns an entropy error when the operating-system random source fails.
    pub fn new(
        user: &UserRecord,
        issuer: &str,
        deployment: &str,
        initiator_id: Uuid,
        admin_initiated: bool,
        now: DateTime<Utc>,
    ) -> Result<Self, ConversionError> {
        let random = crate::authn::tokens::random_base64url::<32>()
            .map_err(|error| ConversionError::Entropy(error.to_string()))?;
        Ok(Self {
            state: format!("{STATE_PREFIX}{random}"),
            user_id: user.id,
            email: user.email.trim().to_lowercase(),
            issuer: issuer.to_owned(),
            deployment: deployment.to_owned(),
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
}

/// Whether a value has the exact canonical conversion-state shape.
#[must_use]
pub fn is_conversion_state(value: &str) -> bool {
    value.strip_prefix(STATE_PREFIX).is_some_and(|random| {
        random.len() == 43
            && random
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    })
}

/// Whether a value uses the conversion namespace, including a malformed value
/// that must fail closed rather than become an ordinary login state.
#[must_use]
pub fn has_conversion_prefix(value: &str) -> bool {
    value.starts_with(STATE_PREFIX)
}

/// Derive a domain-separated key from the existing OIDC flow key. This avoids
/// adding a new deployment secret while preventing flow/cookie substitution.
#[must_use]
pub fn conversion_key(flow_key: &[u8]) -> Vec<u8> {
    <Hmac<Sha256> as KeyInit>::new_from_slice(flow_key)
        .expect("HMAC accepts any key length")
        .chain_update(KEY_DOMAIN)
        .finalize()
        .into_bytes()
        .to_vec()
}

/// Serialize and authenticate a conversion state as `base64url(json).mac`.
///
/// # Errors
///
/// Returns a serialization error if the state cannot be encoded.
pub fn encode_state(key: &[u8], state: &ConversionState) -> Result<String, ConversionError> {
    let json = serde_json::to_vec(state).map_err(|_| ConversionError::Malformed)?;
    let body = URL_SAFE_NO_PAD.encode(json);
    let mac = state_mac(key, body.as_bytes());
    Ok(format!("{body}.{}", URL_SAFE_NO_PAD.encode(mac)))
}

/// Verify a conversion cookie and bind it to one OIDC flow and deployment.
///
/// # Errors
///
/// Returns a structural, authentication, expiry, or flow-mismatch error.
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
        || state.email.is_empty()
        || state.issuer.is_empty()
        || state.deployment.is_empty()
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
    // Permit one second of clock skew at issuance, as Coder does.
    if now.timestamp() < state.iat.saturating_sub(1) {
        return Err(ConversionError::Mismatch);
    }
    let expected_hash = Sha256::digest(expected_state.as_bytes());
    let actual_hash = Sha256::digest(state.state.as_bytes());
    if !bool::from(expected_hash.ct_eq(&actual_hash))
        || state.issuer != issuer
        || state.deployment != deployment
    {
        return Err(ConversionError::Mismatch);
    }
    Ok(state)
}

/// Read and verify the conversion cookie from a callback request.
///
/// # Errors
///
/// Returns an error when the cookie is absent, invalid, expired, or belongs to
/// another flow/provider/deployment.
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

/// `Set-Cookie` value for a conversion authorization.
#[must_use]
pub fn conversion_cookie(value: &str) -> String {
    format!(
        "{CONVERSION_COOKIE}={value}; Path=/; Max-Age={CONVERSION_TTL_SECS}; Secure; HttpOnly; SameSite=Lax"
    )
}

/// Clear the conversion authorization on every callback outcome.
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
        .expect("HMAC accepts any key length")
        .chain_update(body)
        .finalize()
        .into_bytes()
        .to_vec()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConvertRequest {
    /// Required for self-service conversion; ignored for an owner-initiated
    /// conversion of another user.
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

/// `POST /users/{user}/oidc/convert`: start a self-service or tightly
/// owner-authorized account-linking flow.
///
/// # Errors
///
/// Returns authentication, password, RBAC, validation, audit, or signing
/// failures. No identity is bound by this route.
pub async fn convert(
    State(state): State<AppState>,
    Extension(service): Extension<Arc<OidcService>>,
    auth_service: AuthService,
    auth: AuthContext,
    Path(raw): Path<String>,
    parts: Parts,
    Json(body): Json<ConvertRequest>,
) -> Result<Response, ApiError> {
    if auth.user.status != UserStatus::Active {
        return Err(forbidden(
            "Your account must be active to link single sign-on.",
        ));
    }
    let (target, is_self) = resolve_target(&service, &auth, &raw).await?;
    let admin_initiated = !is_self;
    if admin_initiated {
        require_admin(&state, &auth, &target).await?;
    } else {
        if auth.token.kind != TokenKind::Session {
            return Err(forbidden(
                "A signed-in session is required to link your own single sign-on.",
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
    if target.status != UserStatus::Active {
        return Err(forbidden(
            "This account must be active before it can be linked to single sign-on.",
        ));
    }

    let now = Utc::now();
    let settings = service.settings();
    let conversion = ConversionState::new(
        &target,
        service.provider().issuer(),
        &settings.provider.redirect_url,
        auth.user.id,
        admin_initiated,
        now,
    )
    .map_err(|error| {
        ApiError::from(
            libredev_common::Error::internal("Could not start account linking.").with_detail(error),
        )
    })?;
    let cookie_value = encode_state(&conversion_key(&settings.flow_cookie_key), &conversion)
        .map_err(|error| {
            ApiError::from(
                libredev_common::Error::internal("Could not start account linking.")
                    .with_detail(error),
            )
        })?;
    let redirect = flow::sanitize_redirect(body.redirect.as_deref().unwrap_or("/"));
    let query = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("convert", &conversion.state)
        .append_pair("redirect", &redirect)
        .finish();
    let login_url = format!("/api/v1/auth/oidc/login?{query}");

    let event = AuditEvent::from_auth(
        &parts,
        &auth,
        AuditAction::Write,
        AuditResource::new(AuditResourceType::User, target.id.to_string())
            .with_target(target.username.clone()),
    )
    .with_additional(json!({
        "oidc_conversion": "started",
        "target_user_id": target.id,
        "admin_initiated": admin_initiated,
        "expires_at": conversion.exp,
    }));
    state.audit.record(&event).await.map_err(|error| {
        ApiError::from(
            libredev_common::Error::internal("Could not record account-linking audit.")
                .with_detail(error),
        )
    })?;

    let response_body = ConvertResponse {
        state: conversion.state.clone(),
        expires_at: conversion.expires_at(),
        login_url,
        user_id: target.id,
        admin_initiated,
    };
    let mut response = (StatusCode::CREATED, Json(response_body)).into_response();
    set_cookie(&mut response, &conversion_cookie(&cookie_value))?;
    Ok(response)
}

async fn resolve_target(
    service: &OidcService,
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

/// Cross-user conversion is deliberately narrower than ordinary user admin:
/// the durable site-owner assignment is required in addition to the normal
/// user-update decision (which also intersects the credential scope).
async fn require_admin(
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
            "Only a deployment owner can link another user's single sign-on.",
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

fn set_cookie(response: &mut Response, cookie: &str) -> Result<(), ApiError> {
    let value = HeaderValue::from_str(cookie).map_err(|error| {
        ApiError::from(
            libredev_common::Error::internal("Could not set the account-linking cookie.")
                .with_detail(error),
        )
    })?;
    response.headers_mut().append(header::SET_COOKIE, value);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture_state(now: DateTime<Utc>) -> ConversionState {
        ConversionState {
            state: format!("{STATE_PREFIX}{}", "a".repeat(43)),
            user_id: Uuid::now_v7(),
            email: "alice@example.com".to_owned(),
            issuer: "https://idp.invalid".to_owned(),
            deployment: "https://libredev.test/api/v1/auth/oidc/callback".to_owned(),
            initiator_id: Uuid::now_v7(),
            admin_initiated: false,
            iat: now.timestamp(),
            exp: (now + ChronoDuration::seconds(CONVERSION_TTL_SECS)).timestamp(),
        }
    }

    #[test]
    fn signed_state_round_trips_and_rejects_tampering_expiry_and_cross_flow() {
        let now = Utc::now();
        let state = fixture_state(now);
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
                "oidc-convert:different",
                &state.issuer,
                &state.deployment,
            ),
            Err(ConversionError::Mismatch)
        );
        let mut tampered = encoded;
        tampered.push('x');
        assert_eq!(
            decode_state(
                &key,
                &tampered,
                now,
                &state.state,
                &state.issuer,
                &state.deployment,
            ),
            Err(ConversionError::Tampered)
        );
    }

    #[test]
    fn conversion_cookie_is_host_only_and_bounded() {
        let cookie = conversion_cookie("signed-value");
        assert!(cookie.starts_with(&format!("{CONVERSION_COOKIE}=signed-value")));
        for attribute in [
            "Path=/",
            "Max-Age=300",
            "Secure",
            "HttpOnly",
            "SameSite=Lax",
        ] {
            assert!(cookie.contains(attribute), "missing {attribute}");
        }
        assert!(!cookie.contains("Domain="));
        assert!(clear_conversion_cookie().contains("Max-Age=0"));
    }
}
