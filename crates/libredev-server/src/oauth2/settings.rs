//! Deployment settings for the `OAuth2` provider (enable + dynamic
//! registration), persisted in the site `settings` KV like the notifier
//! flags and read fresh on every gated request.
//!
//! Both switches default to **off** (the safety posture this lane exists
//! for: a provider that silently answers `/oauth2/*` on every deployment
//! is an open authorization server). The gates mirror the reference
//! implementation:
//!
//! - `enable = false` hides the protocol tree, the management tree, and
//!   the discovery document behind the same `404` the unmatched-route
//!   fallback answers, as if the surface were not mounted at all.
//! - `allow_dynamic_registration = false` answers `POST /oauth2/register`
//!   with the RFC `403 invalid_request` and drops `registration_endpoint`
//!   from discovery. It never touches the token or revocation endpoints:
//!   existing clients must keep exchanging tokens when new registrations
//!   are turned off.
//!
//! The values are queried per request rather than cached. Registration
//! and discovery are rare, non-hot-path traffic, and a misbehaving client
//! flooding them is a rate-limiting problem (the provider tree already
//! shares the login-family limiter), not a reason to serve a stale flag.

use axum::extract::{Request, State};
use axum::middleware::Next;
use axum::response::{IntoResponse as _, Response};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::PgPool;

use crate::ApiError;
use crate::AppState;
use crate::audit::{AuditAction, AuditEvent, AuditResource};
use crate::authn::AuthContext;
use crate::authorization::{Action, Authorizer, Resource};

use super::error::OAuth2Error;

/// `settings` KV key holding the provider switches as one JSON document.
/// Absence of the row is the all-off default, exactly like the notifier
/// flags treat absence as "not paused".
pub const SETTINGS_KEY: &str = "oauth2_provider_settings";

/// Audit resource label for provider-switch changes. The audit
/// `resource_type` is an open string; a settings row is not an
/// `oauth2_app`, so it gets its own label instead of masquerading as one.
const AUDIT_RESOURCE_TYPE: &str = "oauth2_settings";

/// The two deployment switches. Unknown JSON fields are ignored (a newer
/// writer must not brick an older reader); a wrong field *type* is an
/// error, never a silent default — malformed settings are fail-closed
/// gates and a loud API failure, the same rule the notifier settings
/// follow.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OAuth2ProviderSettings {
    /// Master switch for the whole provider surface (protocol, management,
    /// discovery). Off hides every route as `404`.
    #[serde(default)]
    pub enable: bool,
    /// `POST /oauth2/register` admission, effective only while the
    /// provider itself is enabled. Off also removes
    /// `registration_endpoint` from discovery while token exchange for
    /// existing clients stays live.
    #[serde(default)]
    pub allow_dynamic_registration: bool,
}

impl OAuth2ProviderSettings {
    #[must_use]
    pub fn json(self) -> serde_json::Value {
        json!({
            "enable": self.enable,
            "allow_dynamic_registration": self.allow_dynamic_registration,
        })
    }
}

/// Why a settings read or write failed. Distinct from the store errors the
/// provider lane keeps private; the gate collapses it to fail-closed and
/// the API surfaces it as a 5xx.
#[derive(Debug, thiserror::Error)]
pub enum SettingsError {
    #[error("read oauth2 provider settings: {0}")]
    Read(sqlx::Error),
    #[error("write oauth2 provider settings: {0}")]
    Write(sqlx::Error),
    #[error("stored oauth2 provider settings are invalid: {0}")]
    Invalid(serde_json::Error),
}

/// Read the switches; an absent row is the all-off default.
///
/// # Errors
/// [`SettingsError`] on storage failure or a malformed stored document.
pub async fn read(db: &PgPool) -> Result<OAuth2ProviderSettings, SettingsError> {
    let raw: Option<String> = sqlx::query_scalar("SELECT value FROM settings WHERE key = $1")
        .bind(SETTINGS_KEY)
        .fetch_optional(db)
        .await
        .map_err(SettingsError::Read)?;
    let Some(raw) = raw else {
        return Ok(OAuth2ProviderSettings::default());
    };
    serde_json::from_str(&raw).map_err(SettingsError::Invalid)
}

/// Persist both switches in one document (a torn write could otherwise
/// leave registration on with the provider off, and the gate order would
/// hide the only way back).
///
/// # Errors
/// [`SettingsError`] when the row cannot be written.
pub async fn write(db: &PgPool, settings: OAuth2ProviderSettings) -> Result<(), SettingsError> {
    let value = serde_json::to_string(&settings).map_err(SettingsError::Invalid)?;
    sqlx::query(
        "INSERT INTO settings (key, value, updated_at) VALUES ($1, $2, now())
         ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now()",
    )
    .bind(SETTINGS_KEY)
    .bind(value)
    .execute(db)
    .await
    .map_err(SettingsError::Write)?;
    Ok(())
}

/// Gate answer for the protocol/management/discovery surfaces: is the
/// provider enabled? No database (the provider cannot run at all) and a
/// malformed document both answer `false` — the gate never fails open.
pub async fn provider_enabled(db: Option<&PgPool>) -> bool {
    let Some(db) = db else {
        return false;
    };
    read(db).await.is_ok_and(|settings| settings.enable)
}

/// Registration-admission answer for handler trees, in the provider
/// tree's error shape. A storage failure is reported as `server_error`
/// (a real 5xx the client may retry) rather than silently disabling
/// registration, matching the reference implementation's registration
/// gate. The router-level enable gate has already hidden the tree when no
/// database is attached, so the `None` arm only answers `false` for
/// completeness — fail closed.
///
/// # Errors
/// An RFC `server_error` when the stored document cannot be read.
pub async fn dynamic_registration_enabled(db: Option<&PgPool>) -> Result<bool, OAuth2Error> {
    let Some(db) = db else {
        return Ok(false);
    };
    read(db)
        .await
        .map(|settings| settings.allow_dynamic_registration)
        .map_err(|_| {
            OAuth2Error::new(
                axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                "Failed to check registration availability.",
            )
        })
}

fn settings_api_error(error: SettingsError) -> ApiError {
    match error {
        SettingsError::Read(_) | SettingsError::Write(_) => ApiError::from(
            libredev_common::Error::internal("OAuth2 provider settings storage failure."),
        ),
        SettingsError::Invalid(_) => ApiError::from(libredev_common::Error::internal(
            "Stored OAuth2 provider settings are invalid.",
        )),
    }
}

fn pool_of(state: &AppState) -> Result<PgPool, ApiError> {
    state.db.clone().ok_or_else(|| {
        ApiError::from(libredev_common::Error::unavailable(
            "OAuth2 provider settings require the database.",
        ))
    })
}

/// Router-level gate for the protocol and discovery trees: a disabled
/// provider answers the same envelope `404` the unmatched-route fallback
/// would, so the surface is hidden rather than refused. Mounted outside
/// the `no_store` layer on purpose — a rejection carries no credential,
/// so it needs no cache headers.
pub async fn require_provider_enabled(
    State(state): State<AppState>,
    request: Request,
    next: Next,
) -> Response {
    if provider_enabled(state.db.as_ref()).await {
        next.run(request).await
    } else {
        ApiError::from(libredev_common::Error::not_found()).into_response()
    }
}

/// Handler-level gate for the management tree. A layer would be tidier,
/// but the inventory probe (`tests/openapi_inventory.rs`) proves every
/// snapshot operation is mounted by sending `TRACE` and expecting the
/// method router's `405` without running handlers — a router-layer gate
/// would answer `404` there and read as an unmounted snapshot. Handler
/// gating keeps both contracts: `TRACE` still gets `405`, and every real
/// verb gets the same hidden-`404` answer as the protocol tree.
pub async fn require_provider_enabled_api(state: &AppState) -> Result<(), ApiError> {
    if provider_enabled(state.db.as_ref()).await {
        Ok(())
    } else {
        Err(ApiError::from(libredev_common::Error::not_found()))
    }
}

// ----------------------------------------------------------------------
// Administration API (envelope tree, deliberately NOT gated on `enable`:
// a switch that only worked while already on could never be turned on).
// ----------------------------------------------------------------------

/// Provider-settings routes, merged into `/api/v1`. Separate from
/// [`super::handlers::oauth2_api_router`] because that tree hides when the
/// provider is disabled and this one must not.
pub fn oauth2_settings_router() -> Router<AppState> {
    Router::new().route(
        "/oauth2/settings",
        axum::routing::get(get_settings).put(put_settings),
    )
}

/// `GET /api/v1/oauth2/settings`: the two switches for any authenticated
/// caller. The enable flag is public knowledge anyway (discovery either
/// answers or it `404`s); reading it is not privileged, changing it is.
async fn get_settings(
    State(state): State<AppState>,
    _auth: AuthContext,
) -> Result<Json<OAuth2ProviderSettings>, ApiError> {
    let db = pool_of(&state)?;
    read(&db).await.map(Json).map_err(settings_api_error)
}

/// `PUT /api/v1/oauth2/settings`: replace both switches. Site-scoped
/// `deployment` update RBAC (the same funnel as the notifier pause
/// switch), plus an audit trail for every change: flipping an
/// authorization server on or off is exactly what auditors ask about.
async fn put_settings(
    State(state): State<AppState>,
    authz: Authorizer,
    auth: AuthContext,
    Json(settings): Json<OAuth2ProviderSettings>,
) -> Result<Json<OAuth2ProviderSettings>, ApiError> {
    // Coarse scope gate (scope audit): flipping the deployment's built-in
    // OAuth2 authorization server on or off is a deployment administration
    // verb — the catalog's `deployment:update` — mirroring the engine
    // check below. Read-only or narrowly scoped PATs are refused before
    // roles are consulted; sessions (`libredev:all`) and the
    // deployment-scoped name pass.
    auth.require_scope("deployment:update")?;
    authz.require(Action::Update, &Resource::new("deployment"))?;
    let db = pool_of(&state)?;
    let before = read(&db).await.map_err(settings_api_error)?;
    write(&db, settings).await.map_err(settings_api_error)?;
    let resource =
        AuditResource::new(AUDIT_RESOURCE_TYPE, "provider").with_target("OAuth2 provider settings");
    let event = AuditEvent::background(AuditAction::Write, resource)
        .with_actor(crate::audit::AuditUser {
            id: auth.user.id,
            username: auth.user.username.clone(),
            name: auth.user.username.clone(),
            avatar_url: String::new(),
            email: auth.user.email.clone(),
            status: format!("{:?}", auth.user.status).to_lowercase(),
        })
        .with_diff(&before.json(), &settings.json());
    let _ = state.audit.record(&event).await;
    Ok(Json(settings))
}
