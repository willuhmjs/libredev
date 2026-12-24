//! RFC 8628 device-authorization linking for configured external Git providers.
//!
//! The browser-driven counterpart of the authorization-code flow: the signed-in
//! user asks this server to start a device flow on the provider, types the
//! returned user code at the provider's verification URI, and the UI polls the
//! exchange route at the provider-provided interval. Once the provider hands
//! over a token, the link is saved exactly like a code-flow completion, so the
//! settings page, refresh lane, and claim-time injection see one shape.
//!
//! Security posture:
//! - The pending authorization is *user-bound state*: every begin creates a
//!   record bound to `(user, provider)` and exchange only ever acts for the
//!   caller that created it. A foreign user, or the same user against another
//!   provider path, gets the same 404 as an unknown code — no existence oracle.
//! - Only the SHA-256 digest of the provider's `device_code` is persisted; the
//!   polling credential never rests in plaintext.
//! - Exchange is one-time: a terminal record (`linked`, `expired`, `denied`)
//!   short-circuits further polls server-side without ever charging the
//!   provider another request.
//! - The server additionally enforces the provider's `interval` itself: polls
//!   that arrive before `next_poll_at` answer `authorization_pending` without
//!   touching the network, and `slow_down` raises the stored interval by 5
//!   seconds for this and all later polls (RFC 8628 section 3.5).
//! - Exchange states surface as the spec-17 envelope with the exact RFC 8628
//!   error token in `detail` (`authorization_pending`, `slow_down`,
//!   `expired_token`, `access_denied`, `invalid_grant`) so clients branch on a
//!   stable contract instead of prose.

use std::{
    collections::HashMap,
    fmt,
    sync::{Arc, Mutex},
};

use async_trait::async_trait;
use axum::{
    Json, Router,
    extract::{Path, Query, State, rejection::JsonRejection},
    routing::get,
};
use chrono::{DateTime, Duration, Utc};
use futures_util::StreamExt as _;
use serde::Deserialize;
use sha2::{Digest as _, Sha256};
use sqlx::{PgPool, Row};
use url::Url;
use uuid::Uuid;

use libredev_types::{ExternalAuthDevice, ExternalAuthDeviceExchange};

use crate::secrets::SecretText;
use crate::{ApiError, AppState, authn::AuthContext, authorization::Action};

use super::ExternalAuthError;
use super::oauth::OAuthGrant;
use super::provider::{Provider, callback_return_path, sanitize_return_path};
use super::service::ExternalAuthService;
use super::store::NewOAuthTokens;

/// RFC 8628 section 3.4 grant type used against the provider token endpoint.
const DEVICE_GRANT_TYPE: &str = "urn:ietf:params:oauth:grant-type:device_code";
/// RFC 8628 section 3.2: clients MUST assume 5 seconds when absent.
const DEFAULT_POLL_INTERVAL_SECS: i64 = 5;
const SLOW_DOWN_STEP_SECS: i64 = 5;
const MAX_POLL_INTERVAL_SECS: i64 = 300;
const DEFAULT_EXPIRES_IN_SECS: i64 = 600;
const MAX_EXPIRES_IN_SECS: i64 = 86_400;
const MAX_RESPONSE_BYTES: usize = 64 * 1024;
const REQUEST_TIMEOUT_SECS: u64 = 10;
const MAX_DEVICE_CODE_LEN: usize = 512;

/// Stable `detail` tokens (the RFC 8628 section 3.5 error strings). These are
/// the UI contract for branching on a failed poll; prose may change, these
/// strings may not.
pub const DEVICE_ERROR_PENDING: &str = "authorization_pending";
pub const DEVICE_ERROR_SLOW_DOWN: &str = "slow_down";
pub const DEVICE_ERROR_EXPIRED: &str = "expired_token";
pub const DEVICE_ERROR_DENIED: &str = "access_denied";
pub const DEVICE_ERROR_INVALID_GRANT: &str = "invalid_grant";

/// Device-flow failures. `Rejected` carries the RFC token as envelope
/// `detail`; everything else reuses the module's shared error posture.
#[derive(Debug)]
pub enum DeviceFlowError {
    External(ExternalAuthError),
    /// (RFC 8628 error token, human-readable message)
    Rejected(&'static str, String),
}

impl From<ExternalAuthError> for DeviceFlowError {
    fn from(error: ExternalAuthError) -> Self {
        Self::External(error)
    }
}

impl From<DeviceFlowError> for ApiError {
    fn from(error: DeviceFlowError) -> Self {
        match error {
            DeviceFlowError::External(error) => error.into(),
            DeviceFlowError::Rejected(code, message) => {
                ApiError::from(libredev_common::Error::validation(message).with_detail(code))
            }
        }
    }
}

// ---------------------------------------------------------------------------
// HTTP surface
// ---------------------------------------------------------------------------

/// Device-flow routes. Kept in their own router function so the `OpenAPI`
/// inventory gate can track them independently of the code-flow surface.
pub fn device_routes() -> Router<AppState> {
    Router::new().route(
        "/external-auth/{provider_id}/device",
        get(begin_device).post(exchange_device),
    )
}

#[derive(Debug, Deserialize)]
struct DeviceBeginQuery {
    redirect: Option<String>,
}

#[derive(Deserialize)]
struct DeviceCodeBody {
    device_code: String,
}

impl fmt::Debug for DeviceCodeBody {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DeviceCodeBody")
            .field("device_code", &"<redacted>")
            .finish()
    }
}

fn service(state: &AppState) -> Result<Arc<ExternalAuthService>, ApiError> {
    state.external_auth.clone().ok_or_else(|| {
        ApiError::from(libredev_common::Error::unavailable(
            "External Git authentication is not configured on this deployment.",
        ))
    })
}

/// Begin: `GET /external-auth/{provider}/device`. Personal-update authority:
/// the `update_personal` credential literal plus the engine's owner-scoped
/// decision on the caller's user/external-link resource. The created flow
/// record is bound to the caller and the exact provider path.
async fn begin_device(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(provider_id): Path<String>,
    Query(query): Query<DeviceBeginQuery>,
) -> Result<Json<ExternalAuthDevice>, ApiError> {
    auth.require_scope("update_personal")?;
    super::handlers::authorize_external_link(&state, &auth, Action::UpdatePersonal).await?;
    let service = service(&state)?;
    let device = service
        .begin_device(auth.user.id, &provider_id, query.redirect.as_deref())
        .await?;
    Ok(Json(device))
}

/// Exchange: `POST /external-auth/{provider}/device` with `{"device_code"}`.
/// Poll no faster than the `interval` (seconds) that begin returned; the
/// server enforces it regardless. Success links the provider and answers with
/// the sanitized return path; every RFC 8628 state answers as a 400 envelope
/// whose `detail` carries the exact error token. Authority: personal update
/// — exchanging a granted device code PERSISTS the link, so the
/// `update_personal` literal plus the engine's owner-scoped decision apply;
/// the pre-approval polls fail closed exactly like the linking one.
async fn exchange_device(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(provider_id): Path<String>,
    body: Result<Json<DeviceCodeBody>, JsonRejection>,
) -> Result<Json<ExternalAuthDeviceExchange>, ApiError> {
    auth.require_scope("update_personal")?;
    super::handlers::authorize_external_link(&state, &auth, Action::UpdatePersonal).await?;
    let Json(body) = body.map_err(|_| {
        ApiError::from(libredev_common::Error::validation(
            "A JSON body with a device_code is required.",
        ))
    })?;
    let device_code = body.device_code.trim();
    if device_code.is_empty() || device_code.len() > MAX_DEVICE_CODE_LEN {
        return Err(ApiError::from(libredev_common::Error::validation(
            "The device code is invalid.",
        )));
    }
    let service = service(&state)?;
    let linked = service
        .exchange_device(auth.user.id, &provider_id, device_code)
        .await?;
    Ok(Json(linked))
}

// ---------------------------------------------------------------------------
// Provider device endpoints (RFC 8628 client role)
// ---------------------------------------------------------------------------

/// Successful device authorization from the provider's device endpoint.
pub(crate) struct DeviceAuthorization {
    pub(crate) device_code: SecretText,
    pub(crate) user_code: String,
    pub(crate) verification_uri: String,
    pub(crate) verification_uri_complete: Option<String>,
    pub(crate) expires_in: i64,
    pub(crate) interval: i64,
}

impl fmt::Debug for DeviceAuthorization {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DeviceAuthorization")
            .field("device_code", &"<redacted>")
            .field("user_code", &"<redacted>")
            .field("verification_uri", &self.verification_uri)
            .field("expires_in", &self.expires_in)
            .field("interval", &self.interval)
            .finish_non_exhaustive()
    }
}

/// One polling outcome from the provider's token endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DevicePoll {
    Authorized,
    Pending,
    SlowDown,
    Expired,
    Denied,
    /// The provider answered with an error outside the RFC 8628 retry set.
    Rejected,
}

#[async_trait]
pub(crate) trait DeviceTransport: Send + Sync {
    /// RFC 8628 section 3.1: device authorization request.
    async fn authorize_device(
        &self,
        provider: &Provider,
    ) -> Result<DeviceAuthorization, ExternalAuthError>;
    /// RFC 8628 section 3.4: device access token request. `Ok` carries the
    /// mapped state, plus the grant exactly once when `Authorized`.
    async fn poll_device_token(
        &self,
        provider: &Provider,
        device_code: &str,
    ) -> Result<(DevicePoll, Option<OAuthGrant>), ExternalAuthError>;
}

/// Production transport. Mirrors [`HttpOAuthTransport`]'s SSRF posture: the
/// same validated dial policy, no redirects, bounded bodies.
#[derive(Debug, Default)]
pub(crate) struct HttpDeviceTransport;

impl HttpDeviceTransport {
    async fn client(url: &Url, allow_private: bool) -> Result<reqwest::Client, ExternalAuthError> {
        let dial = crate::net::validated_dial(url, allow_private)
            .await
            .map_err(|_| {
                ExternalAuthError::Unavailable(
                    "The provider network address is not allowed by deployment policy.".to_owned(),
                )
            })?;
        let mut builder = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(std::time::Duration::from_secs(REQUEST_TIMEOUT_SECS));
        if let Some(host) = dial.host() {
            builder = builder.resolve_to_addrs(host, dial.addresses());
        }
        builder.build().map_err(|_| ExternalAuthError::Internal)
    }

    async fn form(
        provider: &Provider,
        url: &Url,
        form: &[(&str, String)],
    ) -> Result<(u16, serde_json::Value), ExternalAuthError> {
        let client = Self::client(url, provider.allow_private_networks).await?;
        let response = client
            .post(url.clone())
            .header(reqwest::header::ACCEPT, "application/json")
            .form(form)
            .send()
            .await
            .map_err(|_| {
                ExternalAuthError::Unavailable(
                    "The Git provider could not be reached. Try again.".to_owned(),
                )
            })?;
        let status = response.status().as_u16();
        let mut stream = response.bytes_stream();
        let mut bytes = Vec::new();
        while let Some(chunk) = stream.next().await {
            let chunk = chunk.map_err(|_| {
                ExternalAuthError::Unavailable(
                    "The provider response could not be read.".to_owned(),
                )
            })?;
            if bytes.len().saturating_add(chunk.len()) > MAX_RESPONSE_BYTES {
                return Err(ExternalAuthError::Unavailable(
                    "The provider response was too large.".to_owned(),
                ));
            }
            bytes.extend_from_slice(&chunk);
        }
        Ok((status, decode_value(&bytes)))
    }
}

/// JSON first; some providers answer form-encoded, so parse that as a best
/// effort instead of losing the error token.
fn decode_value(bytes: &[u8]) -> serde_json::Value {
    if let Ok(value) = serde_json::from_slice::<serde_json::Value>(bytes) {
        return value;
    }
    let text = String::from_utf8_lossy(bytes);
    let pairs: serde_json::Map<String, serde_json::Value> =
        url::form_urlencoded::parse(text.as_bytes())
            .map(|(key, value)| {
                (
                    key.into_owned(),
                    serde_json::Value::String(value.into_owned()),
                )
            })
            .collect();
    serde_json::Value::Object(pairs)
}

fn provider_error_token(value: &serde_json::Value) -> Option<&str> {
    value
        .get("error")
        .and_then(serde_json::Value::as_str)
        .filter(|token| !token.is_empty())
}

fn text_field(value: &serde_json::Value, key: &str) -> Option<String> {
    value
        .get(key)
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned)
        .filter(|text| !text.is_empty())
}

fn clamped(value: &serde_json::Value, key: &str, default: i64, maximum: i64) -> i64 {
    value
        .get(key)
        .and_then(|value| {
            value
                .as_i64()
                .or_else(|| value.as_str().and_then(|text| text.parse().ok()))
        })
        .filter(|number| *number > 0)
        .map_or(default, |number| number.min(maximum))
}

fn device_grant(value: &serde_json::Value) -> Option<OAuthGrant> {
    let access_token = text_field(value, "access_token")?;
    Some(OAuthGrant {
        access_token: SecretText::new(access_token),
        refresh_token: text_field(value, "refresh_token").map(SecretText::new),
        expires_at: (clamped(value, "expires_in", 0, MAX_EXPIRES_IN_SECS) > 0).then(|| {
            Utc::now() + Duration::seconds(clamped(value, "expires_in", 0, MAX_EXPIRES_IN_SECS))
        }),
    })
}

fn map_poll_error(token: &str) -> DevicePoll {
    match token {
        DEVICE_ERROR_PENDING => DevicePoll::Pending,
        DEVICE_ERROR_SLOW_DOWN => DevicePoll::SlowDown,
        DEVICE_ERROR_EXPIRED => DevicePoll::Expired,
        DEVICE_ERROR_DENIED => DevicePoll::Denied,
        _ => DevicePoll::Rejected,
    }
}

#[async_trait]
impl DeviceTransport for HttpDeviceTransport {
    async fn authorize_device(
        &self,
        provider: &Provider,
    ) -> Result<DeviceAuthorization, ExternalAuthError> {
        let Some(url) = &provider.device_code_url else {
            return Err(ExternalAuthError::Configuration(format!(
                "external auth provider {:?} has no device authorization endpoint",
                provider.id
            )));
        };
        let mut form: Vec<(&'static str, String)> = vec![("client_id", provider.client_id.clone())];
        if !provider.scopes.is_empty() {
            form.push(("scope", provider.scopes.join(" ")));
        }
        let (status, value) = Self::form(provider, url, &form).await?;
        if let Some(token) = provider_error_token(&value) {
            return Err(ExternalAuthError::Unavailable(format!(
                "The Git provider refused the device request ({token}). Try again."
            )));
        }
        if status != 200 {
            return Err(ExternalAuthError::Unavailable(format!(
                "The Git provider returned HTTP {status} for the device request. Try again."
            )));
        }
        let device_code = text_field(&value, "device_code").ok_or_else(|| {
            ExternalAuthError::Unavailable(
                "The Git provider did not return a device code.".to_owned(),
            )
        })?;
        let user_code = text_field(&value, "user_code").ok_or_else(|| {
            ExternalAuthError::Unavailable(
                "The Git provider did not return a user code.".to_owned(),
            )
        })?;
        let verification_uri = text_field(&value, "verification_uri").ok_or_else(|| {
            ExternalAuthError::Unavailable(
                "The Git provider did not return a verification URI.".to_owned(),
            )
        })?;
        Ok(DeviceAuthorization {
            device_code: SecretText::new(device_code),
            user_code,
            verification_uri,
            verification_uri_complete: text_field(&value, "verification_uri_complete"),
            expires_in: clamped(
                &value,
                "expires_in",
                DEFAULT_EXPIRES_IN_SECS,
                MAX_EXPIRES_IN_SECS,
            ),
            interval: clamped(
                &value,
                "interval",
                DEFAULT_POLL_INTERVAL_SECS,
                MAX_POLL_INTERVAL_SECS,
            ),
        })
    }

    async fn poll_device_token(
        &self,
        provider: &Provider,
        device_code: &str,
    ) -> Result<(DevicePoll, Option<OAuthGrant>), ExternalAuthError> {
        let form = [
            ("client_id", provider.client_id.clone()),
            ("grant_type", DEVICE_GRANT_TYPE.to_owned()),
            ("device_code", device_code.to_owned()),
        ];
        let (status, value) = Self::form(provider, &provider.token_url, &form).await?;
        if let Some(token) = provider_error_token(&value) {
            return Ok((map_poll_error(token), None));
        }
        if let Some(grant) = device_grant(&value) {
            return Ok((DevicePoll::Authorized, Some(grant)));
        }
        if status != 200 {
            return Err(ExternalAuthError::Unavailable(format!(
                "The Git provider returned HTTP {status} while checking the device code. Try again."
            )));
        }
        Ok((DevicePoll::Rejected, None))
    }
}

// ---------------------------------------------------------------------------
// User-bound device flow sessions
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DeviceFlowStatus {
    Pending,
    Linked,
    Expired,
    Denied,
}

impl DeviceFlowStatus {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Linked => "linked",
            Self::Expired => "expired",
            Self::Denied => "denied",
        }
    }

    fn parse(raw: &str) -> Result<Self, ExternalAuthError> {
        match raw {
            "pending" => Ok(Self::Pending),
            "linked" => Ok(Self::Linked),
            "expired" => Ok(Self::Expired),
            "denied" => Ok(Self::Denied),
            _ => Err(ExternalAuthError::Internal),
        }
    }
}

#[derive(Clone)]
pub(crate) struct NewDeviceFlow {
    pub(crate) user_id: Uuid,
    pub(crate) provider_id: String,
    /// SHA-256 digest of the provider's device code; the polling credential
    /// itself never rests.
    pub(crate) device_code_hash: Vec<u8>,
    pub(crate) return_path: String,
    pub(crate) interval_seconds: i64,
    pub(crate) expires_at: DateTime<Utc>,
}

impl fmt::Debug for NewDeviceFlow {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("NewDeviceFlow")
            .field("user_id", &self.user_id)
            .field("provider_id", &self.provider_id)
            .field("device_code_hash", &"<redacted>")
            .field("return_path", &self.return_path)
            .field("interval_seconds", &self.interval_seconds)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

#[derive(Debug, Clone)]
pub(crate) struct DeviceFlowRecord {
    pub(crate) id: Uuid,
    pub(crate) user_id: Uuid,
    pub(crate) provider_id: String,
    pub(crate) return_path: String,
    pub(crate) status: DeviceFlowStatus,
    pub(crate) interval_seconds: i64,
    pub(crate) expires_at: DateTime<Utc>,
    pub(crate) next_poll_at: DateTime<Utc>,
}

#[async_trait]
pub(crate) trait DeviceFlowStore: Send + Sync {
    /// Store one new flow, invalidating the caller's previous pending flow for
    /// the same provider so retries of begin cannot pile up provider codes.
    async fn begin(&self, flow: NewDeviceFlow) -> Result<DeviceFlowRecord, ExternalAuthError>;
    async fn lookup(
        &self,
        device_code_hash: &[u8],
    ) -> Result<Option<DeviceFlowRecord>, ExternalAuthError>;
    async fn schedule_poll(
        &self,
        id: Uuid,
        next_poll_at: DateTime<Utc>,
        interval_seconds: Option<i64>,
    ) -> Result<(), ExternalAuthError>;
    /// Compare-and-set out of `pending`. `true` means this call made the
    /// transition; concurrent duplicates observe `false`.
    async fn settle(&self, id: Uuid, to: DeviceFlowStatus) -> Result<bool, ExternalAuthError>;
}

/// In-memory store backing [`ExternalAuthService::with_store`]. Production
/// uses the PostgreSQL store below so any replica can answer the poll.
#[derive(Debug, Default)]
pub(crate) struct InMemoryDeviceFlowStore {
    records: Mutex<HashMap<Vec<u8>, DeviceFlowRecord>>,
}

#[async_trait]
impl DeviceFlowStore for InMemoryDeviceFlowStore {
    async fn begin(&self, flow: NewDeviceFlow) -> Result<DeviceFlowRecord, ExternalAuthError> {
        let now = Utc::now();
        let mut records = self.records.lock().expect("device flow lock");
        records.retain(|_, record| {
            if record.user_id == flow.user_id && record.provider_id == flow.provider_id {
                // A retry of begin replaces this lane's previous attempt,
                // whatever its state; other users' sessions stay untouched.
                false
            } else {
                // Keep live lanes for everyone else; sweep the expired.
                record.expires_at > now
            }
        });
        let record = DeviceFlowRecord {
            id: Uuid::now_v7(),
            user_id: flow.user_id,
            provider_id: flow.provider_id,
            return_path: flow.return_path,
            status: DeviceFlowStatus::Pending,
            interval_seconds: flow.interval_seconds,
            expires_at: flow.expires_at,
            next_poll_at: now + Duration::seconds(flow.interval_seconds),
        };
        records.insert(flow.device_code_hash, record.clone());
        Ok(record)
    }

    async fn lookup(
        &self,
        device_code_hash: &[u8],
    ) -> Result<Option<DeviceFlowRecord>, ExternalAuthError> {
        Ok(self
            .records
            .lock()
            .expect("device flow lock")
            .get(device_code_hash)
            .cloned())
    }

    async fn schedule_poll(
        &self,
        id: Uuid,
        next_poll_at: DateTime<Utc>,
        interval_seconds: Option<i64>,
    ) -> Result<(), ExternalAuthError> {
        let mut records = self.records.lock().expect("device flow lock");
        if let Some(record) = records.values_mut().find(|record| record.id == id) {
            record.next_poll_at = next_poll_at;
            if let Some(interval) = interval_seconds {
                record.interval_seconds = interval;
            }
        }
        Ok(())
    }

    async fn settle(&self, id: Uuid, to: DeviceFlowStatus) -> Result<bool, ExternalAuthError> {
        let mut records = self.records.lock().expect("device flow lock");
        if let Some(record) = records.values_mut().find(|record| record.id == id)
            && record.status == DeviceFlowStatus::Pending
        {
            record.status = to;
            return Ok(true);
        }
        Ok(false)
    }
}

/// PostgreSQL store: exchange can land on any replica and begin's record is
/// visible cluster-wide. Only digests and metadata are stored.
pub(crate) struct PgDeviceFlowStore {
    pool: PgPool,
}

impl fmt::Debug for PgDeviceFlowStore {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PgDeviceFlowStore")
            .finish_non_exhaustive()
    }
}

impl PgDeviceFlowStore {
    #[must_use]
    pub(crate) fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    fn map_record(row: &sqlx::postgres::PgRow) -> Result<DeviceFlowRecord, ExternalAuthError> {
        let status: String = row.try_get("status")?;
        Ok(DeviceFlowRecord {
            id: row.try_get("id")?,
            user_id: row.try_get("user_id")?,
            provider_id: row.try_get("provider_id")?,
            return_path: row.try_get("return_path")?,
            status: DeviceFlowStatus::parse(&status)?,
            interval_seconds: i64::from(row.try_get::<i32, _>("interval_seconds")?),
            expires_at: row.try_get("expires_at")?,
            next_poll_at: row.try_get("next_poll_at")?,
        })
    }
}

#[async_trait]
impl DeviceFlowStore for PgDeviceFlowStore {
    async fn begin(&self, flow: NewDeviceFlow) -> Result<DeviceFlowRecord, ExternalAuthError> {
        let now = Utc::now();
        // A retry of begin replaces this user's pending attempt for the same
        // provider, and long-expired rows are swept opportunistically.
        sqlx::query(
            "DELETE FROM external_auth_device_flows
             WHERE (user_id = $1 AND provider_id = $2 AND status = 'pending')
                OR (status = 'pending' AND expires_at < $3)",
        )
        .bind(flow.user_id)
        .bind(&flow.provider_id)
        .bind(now - Duration::days(1))
        .execute(&self.pool)
        .await?;
        let interval =
            i32::try_from(flow.interval_seconds).map_err(|_| ExternalAuthError::Internal)?;
        let row = sqlx::query(
            "INSERT INTO external_auth_device_flows
                 (user_id, provider_id, device_code_hash, return_path, status,
                  interval_seconds, expires_at, next_poll_at)
             VALUES ($1, $2, $3, $4, 'pending', $5, $6, $7)
             RETURNING id, user_id, provider_id, return_path, status,
                       interval_seconds, expires_at, next_poll_at",
        )
        .bind(flow.user_id)
        .bind(&flow.provider_id)
        .bind(&flow.device_code_hash)
        .bind(&flow.return_path)
        .bind(interval)
        .bind(flow.expires_at)
        .bind(now + Duration::seconds(flow.interval_seconds))
        .fetch_one(&self.pool)
        .await?;
        Self::map_record(&row)
    }

    async fn lookup(
        &self,
        device_code_hash: &[u8],
    ) -> Result<Option<DeviceFlowRecord>, ExternalAuthError> {
        let row = sqlx::query(
            "SELECT id, user_id, provider_id, return_path, status,
                    interval_seconds, expires_at, next_poll_at
             FROM external_auth_device_flows
             WHERE device_code_hash = $1",
        )
        .bind(device_code_hash)
        .fetch_optional(&self.pool)
        .await?;
        row.as_ref().map(Self::map_record).transpose()
    }

    async fn schedule_poll(
        &self,
        id: Uuid,
        next_poll_at: DateTime<Utc>,
        interval_seconds: Option<i64>,
    ) -> Result<(), ExternalAuthError> {
        sqlx::query(
            "UPDATE external_auth_device_flows
             SET next_poll_at = $2,
                 interval_seconds = COALESCE($3, interval_seconds),
                 updated_at = now()
             WHERE id = $1",
        )
        .bind(id)
        .bind(next_poll_at)
        .bind(interval_seconds.map(i64_to_i32_or_fail).transpose()?)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn settle(&self, id: Uuid, to: DeviceFlowStatus) -> Result<bool, ExternalAuthError> {
        let row = sqlx::query(
            "UPDATE external_auth_device_flows
             SET status = $2, updated_at = now()
             WHERE id = $1 AND status = 'pending'
             RETURNING id",
        )
        .bind(id)
        .bind(to.as_str())
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.is_some())
    }
}

fn i64_to_i32_or_fail(value: i64) -> Result<i32, ExternalAuthError> {
    i32::try_from(value).map_err(|_| ExternalAuthError::Internal)
}

// ---------------------------------------------------------------------------
// Service use cases
// ---------------------------------------------------------------------------

impl ExternalAuthService {
    /// Honest capability reporting: true only when the deployment actually
    /// has a provider configured for the device flow (surfaced by
    /// `GET /auth/methods`).
    #[must_use]
    pub fn device_flow_enabled(&self) -> bool {
        self.providers.values().any(Provider::device_flow_enabled)
    }

    /// Begin an RFC 8628 device authorization on the provider and bind the
    /// session to `user_id`. The provider's `device_code` is returned to the
    /// caller for polling; only its digest is stored.
    pub async fn begin_device(
        &self,
        user_id: Uuid,
        provider_id: &str,
        return_path: Option<&str>,
    ) -> Result<ExternalAuthDevice, DeviceFlowError> {
        let provider = self.provider(provider_id)?;
        if !provider.device_flow_enabled() {
            return Err(DeviceFlowError::External(ExternalAuthError::Validation(
                "This Git provider does not support device-code linking. Use the regular connect flow."
                    .to_owned(),
            )));
        }
        let return_path = sanitize_return_path(return_path)?;
        let authorization = self.device_transport.authorize_device(provider).await?;
        let expires_at = Utc::now() + Duration::seconds(authorization.expires_in);
        let record = self
            .device_flows
            .begin(NewDeviceFlow {
                user_id,
                provider_id: provider.id.clone(),
                device_code_hash: Sha256::digest(authorization.device_code.expose().as_bytes())
                    .to_vec(),
                return_path,
                interval_seconds: authorization.interval,
                expires_at,
            })
            .await?;
        let verification_uri_complete =
            authorization.verification_uri_complete.unwrap_or_else(|| {
                append_user_code(&authorization.verification_uri, &authorization.user_code)
            });
        Ok(ExternalAuthDevice {
            device_code: authorization.device_code.expose().to_owned(),
            user_code: authorization.user_code,
            verification_uri: authorization.verification_uri,
            verification_uri_complete,
            expires_in: authorization.expires_in,
            interval: record.interval_seconds,
        })
    }

    /// One device-flow poll. The session must exist, belong to the caller and
    /// this exact provider, and still be pending; those gates run before the
    /// provider is contacted, and terminal states never reach the network.
    pub async fn exchange_device(
        &self,
        user_id: Uuid,
        provider_id: &str,
        device_code: &str,
    ) -> Result<ExternalAuthDeviceExchange, DeviceFlowError> {
        let provider = self.provider(provider_id)?;
        if !provider.device_flow_enabled() {
            // Without an endpoint this code could never be exchanged here;
            // indistinguishable from unknown on purpose.
            return Err(DeviceFlowError::External(ExternalAuthError::NotFound));
        }
        let record = self
            .device_flows
            .lookup(&Sha256::digest(device_code.as_bytes()))
            .await?
            .ok_or(DeviceFlowError::External(ExternalAuthError::NotFound))?;
        // User-bound state and provider isolation: wrong owner or wrong
        // provider path is reported exactly like an unknown code.
        if record.user_id != user_id || record.provider_id != provider.id {
            return Err(DeviceFlowError::External(ExternalAuthError::NotFound));
        }
        match record.status {
            DeviceFlowStatus::Linked => {
                return Err(DeviceFlowError::Rejected(
                    DEVICE_ERROR_INVALID_GRANT,
                    "This device code was already used. Start a new device sign-in to link again."
                        .to_owned(),
                ));
            }
            DeviceFlowStatus::Expired => {
                return Err(DeviceFlowError::Rejected(
                    DEVICE_ERROR_EXPIRED,
                    "The device code expired before it was approved. Start again to get a new one."
                        .to_owned(),
                ));
            }
            DeviceFlowStatus::Denied => {
                return Err(DeviceFlowError::Rejected(
                    DEVICE_ERROR_DENIED,
                    "The device was denied at the Git provider. Start again if you meant to allow it."
                        .to_owned(),
                ));
            }
            DeviceFlowStatus::Pending => {}
        }
        let now = Utc::now();
        if now >= record.expires_at {
            let _ = self
                .device_flows
                .settle(record.id, DeviceFlowStatus::Expired)
                .await;
            return Err(DeviceFlowError::Rejected(
                DEVICE_ERROR_EXPIRED,
                "The device code expired before it was approved. Start again to get a new one."
                    .to_owned(),
            ));
        }
        if record.next_poll_at > now {
            // Server-side interval gate: the provider's rate limit stays
            // uncharged and the client gets the RFC's pending signal.
            return Err(DeviceFlowError::Rejected(
                DEVICE_ERROR_PENDING,
                "Waiting for the one-time code to be approved at the Git provider.".to_owned(),
            ));
        }
        let (poll, grant) = self
            .device_transport
            .poll_device_token(provider, device_code)
            .await?;
        match poll {
            DevicePoll::Pending => {
                let _ = self
                    .device_flows
                    .schedule_poll(
                        record.id,
                        now + Duration::seconds(record.interval_seconds),
                        None,
                    )
                    .await;
                Err(DeviceFlowError::Rejected(
                    DEVICE_ERROR_PENDING,
                    "Waiting for the one-time code to be approved at the Git provider.".to_owned(),
                ))
            }
            DevicePoll::SlowDown => {
                // RFC 8628 section 3.5: the interval MUST increase by 5s for
                // this and all subsequent polling.
                let bumped =
                    (record.interval_seconds + SLOW_DOWN_STEP_SECS).min(MAX_POLL_INTERVAL_SECS);
                let _ = self
                    .device_flows
                    .schedule_poll(record.id, now + Duration::seconds(bumped), Some(bumped))
                    .await;
                Err(DeviceFlowError::Rejected(
                    DEVICE_ERROR_SLOW_DOWN,
                    "The Git provider rate-limited the device check. Polling slower now."
                        .to_owned(),
                ))
            }
            DevicePoll::Expired => {
                let _ = self
                    .device_flows
                    .settle(record.id, DeviceFlowStatus::Expired)
                    .await;
                Err(DeviceFlowError::Rejected(
                    DEVICE_ERROR_EXPIRED,
                    "The device code expired before it was approved. Start again to get a new one."
                        .to_owned(),
                ))
            }
            DevicePoll::Denied => {
                let _ = self
                    .device_flows
                    .settle(record.id, DeviceFlowStatus::Denied)
                    .await;
                Err(DeviceFlowError::Rejected(
                    DEVICE_ERROR_DENIED,
                    "The device was denied at the Git provider. Start again if you meant to allow it."
                        .to_owned(),
                ))
            }
            DevicePoll::Rejected => {
                // Back off on the normal interval; the code may still be
                // valid against a provider that answered oddly once.
                let _ = self
                    .device_flows
                    .schedule_poll(
                        record.id,
                        now + Duration::seconds(record.interval_seconds),
                        None,
                    )
                    .await;
                Err(DeviceFlowError::Rejected(
                    DEVICE_ERROR_INVALID_GRANT,
                    "The Git provider rejected this device code. Start a new device sign-in if the problem continues."
                        .to_owned(),
                ))
            }
            DevicePoll::Authorized => {
                let grant = grant.ok_or(DeviceFlowError::External(ExternalAuthError::Internal))?;
                // Same persistence as the code flow: encrypted envelope link
                // with upsert semantics for a repeat of the same grant.
                self.store
                    .save_link(NewOAuthTokens {
                        user_id,
                        provider_id: provider.id.clone(),
                        access_token: grant.access_token,
                        refresh_token: grant.refresh_token,
                        expires_at: grant.expires_at,
                        // Device grants carry no user assertion; settings
                        // validates the identity on the next read.
                        provider_username: String::new(),
                    })
                    .await?;
                let _ = self
                    .device_flows
                    .settle(record.id, DeviceFlowStatus::Linked)
                    .await;
                Ok(ExternalAuthDeviceExchange {
                    redirect: callback_return_path(&record.return_path, &provider.id, "linked")?,
                })
            }
        }
    }
}

/// RFC 8628 `verification_uri_complete`: the provider's URI with the one-time
/// user code carried as `user_code` (used verbatim if the provider supplied it).
fn append_user_code(uri: &str, user_code: &str) -> String {
    let separator = if uri.contains('?') { '&' } else { '?' };
    format!(
        "{uri}{separator}user_code={}",
        url::form_urlencoded::byte_serialize(user_code.as_bytes()).collect::<String>()
    )
}

#[cfg(test)]
mod tests {
    use std::{
        collections::VecDeque,
        sync::{Arc, Mutex},
    };

    use axum::{
        Router,
        body::Body,
        extract::Request,
        http::{Method, StatusCode, header},
    };
    use tower::ServiceExt as _;

    use libredev_config::{Deployment, ExternalAuthConfig};
    use libredev_crypto::envelope::Keyring;

    use crate::{
        AppState,
        authn::{
            AuthService, InMemoryAuthStore,
            store::{Amr, AuthMethod, AuthStore, NewToken, Role, TokenKind},
            tokens,
        },
    };

    use super::super::{
        ExternalAuthError, ExternalAuthService,
        oauth::{OAuthGrant, OAuthTransport},
        provider::Provider,
        store::{ExternalAuthStore, InMemoryExternalAuthStore},
    };
    use super::{
        DeviceAuthorization, DeviceFlowError, DeviceFlowStatus, DeviceFlowStore, DevicePoll,
        DeviceTransport, InMemoryDeviceFlowStore, NewDeviceFlow, append_user_code, clamped,
        decode_value, map_poll_error,
    };

    const ACCESS_URL: &str = "https://control.example/";

    fn keyring() -> Arc<Keyring> {
        Arc::new(Keyring::new(7, [9; 32]))
    }

    fn access_url() -> url::Url {
        url::Url::parse(ACCESS_URL).expect("static access URL")
    }

    fn device_config(id: &str) -> ExternalAuthConfig {
        ExternalAuthConfig {
            id: id.to_owned(),
            provider_type: "github".to_owned(),
            client_id: format!("client-{id}"),
            client_secret: libredev_config::SecretString::new("client-secret"),
            device_flow: true,
            device_code_url: format!("https://git.example.test/{id}/login/device/code"),
            ..ExternalAuthConfig::default()
        }
    }

    fn plain_config(id: &str) -> ExternalAuthConfig {
        ExternalAuthConfig {
            device_flow: false,
            ..device_config(id)
        }
    }

    // -- scripted device transport (no network) -----------------------------

    #[derive(Default)]
    struct FakeTransport {
        authorize: Mutex<VecDeque<Result<DeviceAuthorization, ExternalAuthError>>>,
        polls: Mutex<VecDeque<Result<(DevicePoll, Option<OAuthGrant>), ExternalAuthError>>>,
        authorize_calls: Mutex<usize>,
        poll_calls: Mutex<usize>,
    }

    fn authorization_with(code: &str) -> DeviceAuthorization {
        DeviceAuthorization {
            device_code: crate::secrets::SecretText::new(code.to_owned()),
            user_code: "WDJB-MJHT".to_owned(),
            verification_uri: "https://git.example.test/login/device".to_owned(),
            verification_uri_complete: None,
            expires_in: 3600,
            interval: 0,
        }
    }

    fn authorization() -> DeviceAuthorization {
        authorization_with("provider-device-code")
    }

    fn push_authorize_ok(transport: &Arc<FakeTransport>) {
        transport
            .authorize
            .lock()
            .expect("lock")
            .push_back(Ok(authorization()));
    }

    fn grant() -> OAuthGrant {
        OAuthGrant {
            access_token: crate::secrets::SecretText::new("device-access".to_owned()),
            refresh_token: None,
            expires_at: None,
        }
    }

    #[async_trait::async_trait]
    impl DeviceTransport for FakeTransport {
        async fn authorize_device(
            &self,
            _provider: &Provider,
        ) -> Result<DeviceAuthorization, ExternalAuthError> {
            *self.authorize_calls.lock().expect("lock") += 1;
            self.authorize
                .lock()
                .expect("lock")
                .pop_front()
                .expect("scripted authorize")
        }

        async fn poll_device_token(
            &self,
            _provider: &Provider,
            _device_code: &str,
        ) -> Result<(DevicePoll, Option<OAuthGrant>), ExternalAuthError> {
            *self.poll_calls.lock().expect("lock") += 1;
            self.polls
                .lock()
                .expect("lock")
                .pop_front()
                .expect("scripted poll")
        }
    }

    #[derive(Debug)]
    struct UnusedOAuth;

    #[async_trait::async_trait]
    impl OAuthTransport for UnusedOAuth {
        async fn exchange(
            &self,
            _provider: &Provider,
            _code: &str,
            _verifier: Option<&str>,
        ) -> Result<OAuthGrant, ExternalAuthError> {
            Err(ExternalAuthError::Internal)
        }

        async fn refresh(
            &self,
            _provider: &Provider,
            _refresh_token: &str,
        ) -> Result<OAuthGrant, ExternalAuthError> {
            Err(ExternalAuthError::Internal)
        }

        async fn validate(
            &self,
            _provider: &Provider,
            _access_token: &str,
        ) -> Result<libredev_types::ExternalAuthUser, ExternalAuthError> {
            Err(ExternalAuthError::Internal)
        }

        async fn revoke(&self, _provider: &Provider, _access_token: &str) -> bool {
            false
        }
    }

    struct Harness {
        service: ExternalAuthService,
        links: Arc<InMemoryExternalAuthStore>,
        transport: Arc<FakeTransport>,
        device_flows: Arc<InMemoryDeviceFlowStore>,
    }

    fn harness(configs: &[ExternalAuthConfig]) -> Harness {
        let links = Arc::new(InMemoryExternalAuthStore::new(keyring()));
        let transport = Arc::new(FakeTransport::default());
        let device_flows = Arc::new(InMemoryDeviceFlowStore::default());
        let service = ExternalAuthService::with_store(
            configs,
            Arc::clone(&links) as Arc<dyn ExternalAuthStore>,
            Arc::new(UnusedOAuth) as Arc<dyn OAuthTransport>,
            Some(access_url()),
        )
        .expect("service")
        .with_device(
            Arc::clone(&device_flows) as Arc<dyn DeviceFlowStore>,
            Arc::clone(&transport) as Arc<dyn DeviceTransport>,
        );
        Harness {
            service,
            links,
            transport,
            device_flows,
        }
    }

    fn rejected(error: DeviceFlowError) -> (&'static str, String) {
        match error {
            DeviceFlowError::Rejected(token, message) => (token, message),
            other => panic!("expected a rejected exchange, got {other:?}"),
        }
    }

    async fn digest_lookup(
        store: &InMemoryDeviceFlowStore,
        device_code: &str,
    ) -> Option<super::DeviceFlowRecord> {
        let digest = <sha2::Sha256 as sha2::Digest>::digest(device_code.as_bytes()).to_vec();
        store.lookup(&digest).await.expect("store")
    }

    // -- configuration and capability ----------------------------------------

    #[test]
    fn device_flow_requires_a_code_url_at_construction() {
        let config = ExternalAuthConfig {
            device_flow: true,
            device_code_url: String::new(),
            ..device_config("github")
        };
        let error = ExternalAuthService::with_store(
            &[config],
            Arc::new(InMemoryExternalAuthStore::new(keyring())) as Arc<dyn ExternalAuthStore>,
            Arc::new(UnusedOAuth) as Arc<dyn OAuthTransport>,
            Some(access_url()),
        )
        .expect_err("enabled without an endpoint must fail closed");
        assert!(matches!(error, ExternalAuthError::Configuration(_)));
    }

    #[test]
    fn capability_reports_only_configured_providers() {
        let off = harness(&[plain_config("github")]);
        assert!(!off.service.device_flow_enabled());
        let on = harness(&[plain_config("gitea"), device_config("github")]);
        assert!(on.service.device_flow_enabled());
    }

    #[tokio::test]
    async fn begin_refuses_providers_without_the_device_flow() {
        let h = harness(&[plain_config("github")]);
        let error = h
            .service
            .begin_device(uuid::Uuid::now_v7(), "github", None)
            .await
            .expect_err("plain providers use the code flow");
        assert!(matches!(
            error,
            DeviceFlowError::External(ExternalAuthError::Validation(_))
        ));
        assert_eq!(*h.transport.authorize_calls.lock().expect("lock"), 0);
    }

    // -- begin: state binding -------------------------------------------------

    #[tokio::test]
    async fn begin_stores_only_the_digest_and_defaults_the_complete_uri() {
        let h = harness(&[device_config("github")]);
        push_authorize_ok(&h.transport);
        let user = uuid::Uuid::now_v7();
        let device = h
            .service
            .begin_device(user, "github", None)
            .await
            .expect("begin");
        assert_eq!(device.user_code, "WDJB-MJHT");
        assert_eq!(device.device_code, "provider-device-code");
        assert_eq!(
            device.verification_uri_complete,
            "https://git.example.test/login/device?user_code=WDJB-MJHT"
        );
        let record = digest_lookup(&h.device_flows, "provider-device-code")
            .await
            .expect("record");
        assert_eq!(record.user_id, user);
        assert_eq!(record.provider_id, "github");
        assert_eq!(record.status, DeviceFlowStatus::Pending);
    }

    #[tokio::test]
    async fn re_begin_replaces_the_previous_pending_attempt() {
        let h = harness(&[device_config("github")]);
        h.transport
            .authorize
            .lock()
            .expect("lock")
            .push_back(Ok(authorization_with("first-device-code")));
        h.transport
            .authorize
            .lock()
            .expect("lock")
            .push_back(Ok(authorization_with("second-device-code")));
        let user = uuid::Uuid::now_v7();
        let first = h
            .service
            .begin_device(user, "github", None)
            .await
            .expect("begin");
        let second = h
            .service
            .begin_device(user, "github", None)
            .await
            .expect("begin");
        assert_eq!(first.device_code, "first-device-code");
        assert_eq!(second.device_code, "second-device-code");
        assert!(
            digest_lookup(&h.device_flows, &first.device_code)
                .await
                .is_none(),
            "the superseded lane must be gone"
        );
        assert!(
            digest_lookup(&h.device_flows, &second.device_code)
                .await
                .is_some()
        );
    }

    // -- exchange: gating and RFC 8628 states ----------------------------------

    #[tokio::test]
    async fn exchange_is_bound_to_the_beginning_user_and_provider() {
        let h = harness(&[device_config("github"), device_config("gitlab")]);
        push_authorize_ok(&h.transport);
        let alice = uuid::Uuid::now_v7();
        let bob = uuid::Uuid::now_v7();
        let device = h
            .service
            .begin_device(alice, "github", None)
            .await
            .expect("begin");
        // Wrong user: identical answer to an unknown code.
        let wrong_user = h
            .service
            .exchange_device(bob, "github", &device.device_code)
            .await
            .expect_err("foreign users never see another lane");
        assert!(matches!(
            wrong_user,
            DeviceFlowError::External(ExternalAuthError::NotFound)
        ));
        // Right user, wrong provider path: same opaque answer.
        let wrong_provider = h
            .service
            .exchange_device(alice, "gitlab", &device.device_code)
            .await
            .expect_err("provider isolation");
        assert!(matches!(
            wrong_provider,
            DeviceFlowError::External(ExternalAuthError::NotFound)
        ));
        // Unknown code: same 404 posture.
        let unknown = h
            .service
            .exchange_device(alice, "github", "not-a-code")
            .await
            .expect_err("unknown digest");
        assert!(matches!(
            unknown,
            DeviceFlowError::External(ExternalAuthError::NotFound)
        ));
        assert_eq!(*h.transport.poll_calls.lock().expect("lock"), 0);
    }

    #[tokio::test]
    async fn the_interval_gate_answers_pending_without_charging_the_provider() {
        let h = harness(&[device_config("github")]);
        {
            let mut authorize = authorization();
            authorize.interval = 60;
            h.transport
                .authorize
                .lock()
                .expect("lock")
                .push_back(Ok(authorize));
        }
        let user = uuid::Uuid::now_v7();
        let device = h
            .service
            .begin_device(user, "github", None)
            .await
            .expect("begin");
        // Immediate poll: far too fast; must short-circuit locally.
        let (token, _) = rejected(
            h.service
                .exchange_device(user, "github", &device.device_code)
                .await
                .expect_err("too soon"),
        );
        assert_eq!(token, super::DEVICE_ERROR_PENDING);
        assert_eq!(*h.transport.poll_calls.lock().expect("lock"), 0);
    }

    #[tokio::test]
    async fn provider_pending_keeps_polling_and_slow_down_raises_the_interval() {
        let h = harness(&[device_config("github")]);
        push_authorize_ok(&h.transport);
        let user = uuid::Uuid::now_v7();
        let device = h
            .service
            .begin_device(user, "github", None)
            .await
            .expect("begin");
        h.transport
            .polls
            .lock()
            .expect("lock")
            .push_back(Ok((DevicePoll::Pending, None)));
        let (token, _) = rejected(
            h.service
                .exchange_device(user, "github", &device.device_code)
                .await
                .expect_err("pending"),
        );
        assert_eq!(token, super::DEVICE_ERROR_PENDING);
        // RFC 8628 section 3.5: slow_down must raise the stored interval by 5
        // seconds for this and all later polls.
        h.transport
            .polls
            .lock()
            .expect("lock")
            .push_back(Ok((DevicePoll::SlowDown, None)));
        let (token, _) = rejected(
            h.service
                .exchange_device(user, "github", &device.device_code)
                .await
                .expect_err("slow_down"),
        );
        assert_eq!(token, super::DEVICE_ERROR_SLOW_DOWN);
        let record = digest_lookup(&h.device_flows, &device.device_code)
            .await
            .expect("record");
        assert_eq!(record.interval_seconds, 5);
        // The bumped interval now gates the next poll server-side.
        let (token, _) = rejected(
            h.service
                .exchange_device(user, "github", &device.device_code)
                .await
                .expect_err("gated"),
        );
        assert_eq!(token, super::DEVICE_ERROR_PENDING);
        assert_eq!(*h.transport.poll_calls.lock().expect("lock"), 2);
    }

    #[tokio::test]
    async fn expiry_settles_the_lane_and_stops_hitting_the_provider() {
        let h = harness(&[device_config("github")]);
        {
            let mut authorize = authorization();
            authorize.expires_in = 0;
            h.transport
                .authorize
                .lock()
                .expect("lock")
                .push_back(Ok(authorize));
        }
        let user = uuid::Uuid::now_v7();
        let device = h
            .service
            .begin_device(user, "github", None)
            .await
            .expect("begin");
        let (token, _) = rejected(
            h.service
                .exchange_device(user, "github", &device.device_code)
                .await
                .expect_err("expired"),
        );
        assert_eq!(token, super::DEVICE_ERROR_EXPIRED);
        // Second poll never reaches the provider: the lane settled expired.
        let (token, _) = rejected(
            h.service
                .exchange_device(user, "github", &device.device_code)
                .await
                .expect_err("still expired"),
        );
        assert_eq!(token, super::DEVICE_ERROR_EXPIRED);
        assert_eq!(*h.transport.poll_calls.lock().expect("lock"), 0);
        let record = digest_lookup(&h.device_flows, &device.device_code)
            .await
            .expect("record");
        assert_eq!(record.status, DeviceFlowStatus::Expired);
    }

    #[tokio::test]
    async fn provider_denial_settles_the_lane() {
        let h = harness(&[device_config("github")]);
        push_authorize_ok(&h.transport);
        let user = uuid::Uuid::now_v7();
        let device = h
            .service
            .begin_device(user, "github", None)
            .await
            .expect("begin");
        h.transport
            .polls
            .lock()
            .expect("lock")
            .push_back(Ok((DevicePoll::Denied, None)));
        let (token, _) = rejected(
            h.service
                .exchange_device(user, "github", &device.device_code)
                .await
                .expect_err("denied"),
        );
        assert_eq!(token, super::DEVICE_ERROR_DENIED);
        let (token, _) = rejected(
            h.service
                .exchange_device(user, "github", &device.device_code)
                .await
                .expect_err("short-circuited"),
        );
        assert_eq!(token, super::DEVICE_ERROR_DENIED);
        assert_eq!(*h.transport.poll_calls.lock().expect("lock"), 1);
        assert_eq!(
            digest_lookup(&h.device_flows, &device.device_code)
                .await
                .expect("record")
                .status,
            DeviceFlowStatus::Denied
        );
    }

    #[tokio::test]
    async fn authorization_links_once_and_replays_are_refused() {
        let h = harness(&[device_config("github")]);
        push_authorize_ok(&h.transport);
        let user = uuid::Uuid::now_v7();
        let device = h
            .service
            .begin_device(user, "github", Some("/workspaces"))
            .await
            .expect("begin");
        h.transport
            .polls
            .lock()
            .expect("lock")
            .push_back(Ok((DevicePoll::Authorized, Some(grant()))));
        let exchanged = h
            .service
            .exchange_device(user, "github", &device.device_code)
            .await
            .expect("linked");
        assert!(exchanged.redirect.starts_with("/workspaces?"));
        assert!(exchanged.redirect.contains("provider=github"));
        assert!(exchanged.redirect.contains("external_auth=linked"));
        let link = h
            .links
            .link(user, "github")
            .await
            .expect("store")
            .expect("link");
        // Device grants carry no username assertion; settings validates later.
        assert!(link.provider_username.is_empty());
        // One-time: the used code can never link again.
        let (token, _) = rejected(
            h.service
                .exchange_device(user, "github", &device.device_code)
                .await
                .expect_err("replay"),
        );
        assert_eq!(token, super::DEVICE_ERROR_INVALID_GRANT);
        assert_eq!(*h.transport.poll_calls.lock().expect("lock"), 1);
        assert_eq!(
            digest_lookup(&h.device_flows, &device.device_code)
                .await
                .expect("record")
                .status,
            DeviceFlowStatus::Linked
        );
    }

    // -- response decoding helpers --------------------------------------------

    #[test]
    fn decode_value_falls_back_to_form_encoding() {
        let json = decode_value(br#"{"error":"slow_down"}"#);
        assert_eq!(json["error"], "slow_down");
        let form = decode_value(b"error=authorization_pending&interval=10");
        assert_eq!(form["error"], "authorization_pending");
        assert_eq!(form["interval"], "10");
    }

    #[test]
    fn clamped_defaults_parses_strings_and_caps_the_maximum() {
        let value = serde_json::json!({"interval": "12", "expires_in": 999_999});
        assert_eq!(clamped(&value, "interval", 5, 300), 12);
        assert_eq!(clamped(&value, "expires_in", 600, 86_400), 86_400);
        assert_eq!(clamped(&value, "missing", 5, 300), 5);
        assert_eq!(
            clamped(&serde_json::json!({"interval": 0}), "interval", 5, 300),
            5
        );
    }

    #[test]
    fn unknown_provider_errors_map_to_rejected() {
        assert_eq!(map_poll_error("authorization_pending"), DevicePoll::Pending);
        assert_eq!(map_poll_error("expired_token"), DevicePoll::Expired);
        assert_eq!(
            map_poll_error("unsupported_grant_type"),
            DevicePoll::Rejected
        );
    }

    #[test]
    fn complete_uri_appends_once_per_separator_style() {
        // `byte_serialize` is application/x-www-form-urlencoded, so spaces
        // ride as `+` exactly like a form post would send them.
        assert_eq!(
            append_user_code("https://g.test/d", "AB CD"),
            "https://g.test/d?user_code=AB+CD"
        );
        assert_eq!(
            append_user_code("https://g.test/d?x=1", "WXYZ"),
            "https://g.test/d?x=1&user_code=WXYZ"
        );
    }

    #[test]
    fn status_wire_strings_round_trip() {
        for status in [
            DeviceFlowStatus::Pending,
            DeviceFlowStatus::Linked,
            DeviceFlowStatus::Expired,
            DeviceFlowStatus::Denied,
        ] {
            assert_eq!(
                DeviceFlowStatus::parse(status.as_str()).expect("round trip"),
                status
            );
        }
        assert!(DeviceFlowStatus::parse("weird").is_err());
    }

    #[tokio::test]
    async fn in_memory_store_is_one_time_on_settle() {
        let store = InMemoryDeviceFlowStore::default();
        let record = store
            .begin(NewDeviceFlow {
                user_id: uuid::Uuid::now_v7(),
                provider_id: "github".to_owned(),
                device_code_hash: vec![7u8; 32],
                return_path: "/settings".to_owned(),
                interval_seconds: 5,
                expires_at: chrono::Utc::now() + chrono::Duration::minutes(5),
            })
            .await
            .expect("begin");
        assert_eq!(
            store
                .lookup(&[7u8; 32])
                .await
                .expect("store")
                .expect("record")
                .id,
            record.id
        );
        assert!(
            store
                .settle(record.id, DeviceFlowStatus::Linked)
                .await
                .expect("settle")
        );
        assert!(
            !store
                .settle(record.id, DeviceFlowStatus::Denied)
                .await
                .expect("settle"),
            "terminal lanes never transition again"
        );
    }

    // -- mounted HTTP surface ---------------------------------------------------

    async fn pat(auth: &AuthService, user_id: uuid::Uuid, scopes: &[&str]) -> String {
        let (id, secret, full) = tokens::mint("pat").expect("mint");
        let hashed = auth.tokens().hash_secret(&secret).expect("hash");
        auth.store()
            .create_token(
                &id,
                NewToken {
                    user_id,
                    kind: TokenKind::Pat,
                    hashed_secret: hashed,
                    scopes: scopes.iter().map(|scope| (*scope).to_owned()).collect(),
                    name: "test".to_owned(),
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
        full
    }

    struct Web {
        app: Router,
        alice: String,
        read_only: String,
    }

    async fn web(configs: &[ExternalAuthConfig]) -> (Web, Harness, uuid::Uuid) {
        let deployment = Deployment::default();
        let auth_store = Arc::new(InMemoryAuthStore::new());
        let auth =
            AuthService::with_store(Arc::clone(&auth_store) as Arc<dyn AuthStore>, &deployment);
        let ids = {
            let mut ids = Vec::new();
            for (name, email) in [("ann", "ann@example.com"), ("bob", "bob@example.com")] {
                ids.push(
                    auth_store
                        .create_user(email, name, "hash", Role::Member)
                        .await
                        .expect("user")
                        .id,
                );
            }
            ids
        };
        let h = harness(configs);
        let app = crate::external_auth::routes()
            .layer(tower_http::add_extension::AddExtensionLayer::new(
                auth.clone(),
            ))
            .with_state(AppState::new(deployment).with_external_auth(Arc::new(h.service.clone())));
        let web = Web {
            app,
            alice: pat(&auth, ids[0], &["libredev:all"]).await,
            read_only: pat(&auth, ids[0], &["read"]).await,
        };
        (web, h, ids[0])
    }

    async fn call(
        app: &Router,
        token: &str,
        uri: &str,
        method: Method,
        body: Option<serde_json::Value>,
    ) -> (StatusCode, serde_json::Value) {
        let builder = Request::builder()
            .method(method)
            .uri(uri)
            .header(header::AUTHORIZATION, format!("Bearer {token}"));
        let request = match body {
            Some(value) => builder
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(value.to_string()))
                .expect("request"),
            None => builder.body(Body::empty()).expect("request"),
        };
        let response = app.clone().oneshot(request).await.expect("response");
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), 64 * 1024)
            .await
            .expect("body");
        let json = if bytes.is_empty() {
            serde_json::Value::Null
        } else {
            serde_json::from_slice(&bytes).expect("json")
        };
        (status, json)
    }

    #[tokio::test]
    async fn anonymous_begin_is_rejected() {
        let (web, _h, _alice) = web(&[device_config("github")]).await;
        let response = web
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/external-auth/github/device")
                    .body(Body::empty())
                    .expect("request"),
            )
            .await
            .expect("response");
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn begin_over_http_returns_the_device_payload() {
        let (web, h, _alice) = web(&[device_config("github")]).await;
        push_authorize_ok(&h.transport);
        let (status, body) = call(
            &web.app,
            &web.alice,
            "/external-auth/github/device",
            Method::GET,
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["user_code"], "WDJB-MJHT");
        assert_eq!(body["device_code"], "provider-device-code");
        assert_eq!(
            body["verification_uri"],
            "https://git.example.test/login/device"
        );
    }

    #[tokio::test]
    async fn begin_on_a_plain_provider_answers_validation() {
        let (web, _h, _alice) = web(&[plain_config("github")]).await;
        let (status, body) = call(
            &web.app,
            &web.alice,
            "/external-auth/github/device",
            Method::GET,
            None,
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body["code"], "VALIDATION_FAILED");
    }

    #[tokio::test]
    async fn exchange_validates_the_body_and_scope() {
        let (web, _h, _alice) = web(&[device_config("github")]).await;
        // Missing body.
        let (status, body) = call(
            &web.app,
            &web.alice,
            "/external-auth/github/device",
            Method::POST,
            None,
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body["code"], "VALIDATION_FAILED");
        // Empty code.
        let (status, _) = call(
            &web.app,
            &web.alice,
            "/external-auth/github/device",
            Method::POST,
            Some(serde_json::json!({"device_code": "  "})),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        // A read-only token cannot consume grants.
        let (status, body) = call(
            &web.app,
            &web.read_only,
            "/external-auth/github/device",
            Method::POST,
            Some(serde_json::json!({"device_code": "whatever"})),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(body["code"], "FORBIDDEN");
    }

    #[tokio::test]
    async fn pending_polls_surface_the_rfc_token_in_the_envelope_detail() {
        let (web, h, _alice) = web(&[device_config("github")]).await;
        push_authorize_ok(&h.transport);
        let (status, begin) = call(
            &web.app,
            &web.alice,
            "/external-auth/github/device",
            Method::GET,
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let code = begin["device_code"].as_str().expect("code").to_owned();
        h.transport
            .polls
            .lock()
            .expect("lock")
            .push_back(Ok((DevicePoll::Pending, None)));
        let (status, body) = call(
            &web.app,
            &web.alice,
            "/external-auth/github/device",
            Method::POST,
            Some(serde_json::json!({"device_code": code})),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body["code"], "VALIDATION_FAILED");
        assert_eq!(body["detail"], "authorization_pending");
    }

    #[tokio::test]
    async fn exchange_completes_the_link_over_http() {
        let (web, h, alice) = web(&[device_config("github")]).await;
        push_authorize_ok(&h.transport);
        let (_status, begin) = call(
            &web.app,
            &web.alice,
            "/external-auth/github/device?redirect=/workspaces",
            Method::GET,
            None,
        )
        .await;
        let code = begin["device_code"].as_str().expect("code").to_owned();
        h.transport
            .polls
            .lock()
            .expect("lock")
            .push_back(Ok((DevicePoll::Authorized, Some(grant()))));
        let (status, body) = call(
            &web.app,
            &web.alice,
            "/external-auth/github/device",
            Method::POST,
            Some(serde_json::json!({"device_code": code})),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let redirect = body["redirect"].as_str().expect("redirect");
        assert!(redirect.starts_with("/workspaces?"));
        assert!(redirect.contains("external_auth=linked"));
        assert!(
            h.links
                .link(alice, "github")
                .await
                .expect("store")
                .is_some()
        );
    }

    // -- HttpDeviceTransport pinned-dial posture ------------------------------

    mod pinned_dial {
        use std::net::SocketAddr;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        use tokio::net::TcpListener;

        use libredev_config::ExternalAuthConfig;

        use crate::external_auth::ExternalAuthError;
        use crate::external_auth::device::{DeviceTransport, HttpDeviceTransport};
        use crate::external_auth::provider::Provider;

        /// Minimal scripted HTTP/1.1 responder on loopback: answers every
        /// request with `response` and counts hits. Drains form POST bodies.
        /// All tests stay fully local; no live external service is contacted.
        struct ScriptedServer {
            address: SocketAddr,
            hits: Arc<AtomicUsize>,
        }

        impl ScriptedServer {
            async fn serving(response: String) -> Self {
                let listener = TcpListener::bind("127.0.0.1:0")
                    .await
                    .expect("bind scripted server");
                let address = listener.local_addr().expect("addr");
                let hits = Arc::new(AtomicUsize::new(0));
                let counter = Arc::clone(&hits);
                tokio::spawn(async move {
                    while let Ok((mut socket, _)) = listener.accept().await {
                        counter.fetch_add(1, Ordering::SeqCst);
                        let mut request = Vec::new();
                        let mut chunk = [0_u8; 512];
                        loop {
                            match socket.read(&mut chunk).await {
                                Ok(0) | Err(_) => break,
                                Ok(read) => {
                                    request.extend_from_slice(&chunk[..read]);
                                    if request.windows(4).any(|w| w == b"\r\n\r\n") {
                                        break;
                                    }
                                }
                            }
                        }
                        let headers = String::from_utf8_lossy(&request).to_ascii_lowercase();
                        let body_len = headers
                            .lines()
                            .find_map(|line| line.strip_prefix("content-length:"))
                            .and_then(|value| value.trim().parse::<usize>().ok())
                            .unwrap_or(0);
                        let head_end = request
                            .windows(4)
                            .position(|w| w == b"\r\n\r\n")
                            .map_or(request.len(), |position| position + 4);
                        let mut received = request.len().saturating_sub(head_end);
                        while received < body_len {
                            match socket.read(&mut chunk).await {
                                Ok(0) | Err(_) => break,
                                Ok(read) => received += read,
                            }
                        }
                        let _ = socket.write_all(response.as_bytes()).await;
                        let _ = socket.shutdown().await;
                    }
                });
                Self { address, hits }
            }

            fn url(&self, path: &str) -> String {
                format!("http://{}{path}", self.address)
            }

            fn hits(&self) -> usize {
                self.hits.load(Ordering::SeqCst)
            }
        }

        fn http_response(status: &str, location: Option<&str>, body: &str) -> String {
            let mut response = format!("HTTP/1.1 {status}\r\n");
            if let Some(location) = location {
                response.push_str(&format!("Location: {location}\r\n"));
            }
            response.push_str(&format!(
                "Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            ));
            response
        }

        fn device_provider(device_url: &str, token_url: &str, allow_private: bool) -> Provider {
            Provider::new(
                &ExternalAuthConfig {
                    id: "git".to_owned(),
                    provider_type: "github".to_owned(),
                    client_id: "client".to_owned(),
                    client_secret: libredev_config::SecretString::new("client-secret"),
                    token_url: token_url.to_owned(),
                    device_flow: true,
                    device_code_url: device_url.to_owned(),
                    allow_private_networks: allow_private,
                    ..ExternalAuthConfig::default()
                },
                Some(&url::Url::parse("https://control.example/").expect("access url")),
            )
            .expect("provider")
        }

        const DEVICE_PATH: &str = "/login/device/code";
        const TOKEN_PATH: &str = "/login/oauth/access_token";

        #[tokio::test]
        async fn blocked_provider_endpoints_are_refused_before_any_socket() {
            // Spec 18 item 15: device authorize and poll dials must never
            // reach the always-blocked ranges, with or without the private
            // opt-in. Numeric hosts keep this offline-deterministic: no DNS.
            for allow_private in [false, true] {
                for base in [
                    "https://169.254.169.254",
                    "https://169.254.36.36",
                    "https://[fe80::dead:beef]",
                    "https://0.0.0.0",
                    "https://224.0.0.1",
                ] {
                    let provider = device_provider(
                        &format!("{base}{DEVICE_PATH}"),
                        &format!("{base}{TOKEN_PATH}"),
                        allow_private,
                    );
                    let transport = HttpDeviceTransport;
                    let error = transport
                        .authorize_device(&provider)
                        .await
                        .expect_err("kill-path device endpoints must be refused before connect");
                    assert!(
                        matches!(error, ExternalAuthError::Unavailable(_)),
                        "{base}: expected a policy refusal, got {error:?}"
                    );
                    let error = transport
                        .poll_device_token(&provider, "device-code")
                        .await
                        .expect_err("kill-path token endpoints must be refused before connect");
                    assert!(
                        matches!(error, ExternalAuthError::Unavailable(_)),
                        "{base}: poll expected a policy refusal, got {error:?}"
                    );
                }
            }
            // Public-web posture: private ranges need the opt-in.
            let provider = device_provider(
                &format!("https://127.0.0.1:9{DEVICE_PATH}"),
                &format!("https://127.0.0.1:9{TOKEN_PATH}"),
                false,
            );
            let error = HttpDeviceTransport
                .authorize_device(&provider)
                .await
                .expect_err("loopback requires the allow_private_networks opt-in");
            assert!(matches!(error, ExternalAuthError::Unavailable(_)));
        }

        #[tokio::test]
        async fn redirects_are_refused_not_followed() {
            // A 302 from the device endpoint toward a host handing out device
            // codes for anybody must fail the begin, not silently move it.
            let target = ScriptedServer::serving(http_response(
                "200 OK",
                None,
                r#"{"device_code":"redirected","user_code":"WDJB-MJHT","verification_uri":"https://git.example.test/d"}"#,
            ))
            .await;
            let redirector = ScriptedServer::serving(http_response(
                "302 Found",
                Some(&target.url(DEVICE_PATH)),
                "",
            ))
            .await;
            let provider = device_provider(
                &redirector.url(DEVICE_PATH),
                &format!("https://git.example.test{TOKEN_PATH}"),
                true,
            );
            let error = HttpDeviceTransport
                .authorize_device(&provider)
                .await
                .expect_err("a redirect away from the configured endpoint must fail the begin");
            assert!(
                matches!(error, ExternalAuthError::Unavailable(_)),
                "{error:?}"
            );
            assert_eq!(redirector.hits(), 1);
            assert_eq!(target.hits(), 0, "the redirect target must never be dialed");
        }

        #[tokio::test]
        async fn opted_in_private_provider_endpoints_still_work() {
            // The self-hosted opt-in must still begin device flows: the
            // pinned client dials the validated loopback address exactly once.
            let server = ScriptedServer::serving(http_response(
                "200 OK",
                None,
                r#"{"device_code":"provider-device-code","user_code":"WDJB-MJHT","verification_uri":"https://git.example.test/d","expires_in":600,"interval":5}"#,
            ))
            .await;
            let provider = device_provider(
                &server.url(DEVICE_PATH),
                &format!("https://git.example.test{TOKEN_PATH}"),
                true,
            );
            let authorization = HttpDeviceTransport
                .authorize_device(&provider)
                .await
                .expect("opted-in loopback endpoint is dialled through the pinned client");
            assert_eq!(authorization.device_code.expose(), "provider-device-code");
            assert_eq!(server.hits(), 1);
        }
    }
}
