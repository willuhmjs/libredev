//! Owner-scoped Web Push HTTP routes. Every route enforces a credential
//! scope first — reads and self-addressed mutations behind the narrow
//! personal literals (`read_personal`/`update_personal`, with self requests
//! evaluating `Action::ReadPersonal`/`Action::UpdatePersonal` through the
//! engine's owner-scoped self-service floor), foreign-addressed mutations
//! behind the generic `update` gate plus ordinary-verb RBAC — so empty,
//! generic, and read-only credentials fail closed; full-scope sessions
//! retain owner access.

use std::sync::Arc;

use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, Extension, Path, State},
    http::{HeaderMap, StatusCode, header},
    routing::{get, post},
};
use libredev_common::Error;
use serde::Serialize;
use sqlx::Row as _;
use uuid::Uuid;

use crate::{
    ApiError, ApiResult, AppState,
    authn::AuthContext,
    authorization::{Action, Authorizer, Resource},
    backfill,
};

use super::{
    DeleteSubscriptionInput, SubscriptionInput, WebpushError, WebpushMessage, WebpushService,
    crypto::CryptoError,
};

/// Public, non-secret Web Push settings for the browser settings page.
#[derive(Clone, Serialize)]
pub struct WebpushConfigResponse {
    pub enabled: bool,
    pub public_key: Option<String>,
    /// The existing readable double-submit proof, returned only to an
    /// authenticated same-origin caller so a classic service worker can
    /// rotate subscriptions without access to `document.cookie`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub csrf_token: Option<String>,
}

/// Routes relative to `/api/v1`. The production router installs an
/// `Arc<WebpushService>` extension; focused tests can install a mocked one.
pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/notifications/webpush", get(config))
        .route(
            "/users/{user}/webpush/subscription",
            post(create_subscription).delete(delete_subscription),
        )
        .route("/users/{user}/webpush/test", post(test_subscription))
        .layer(DefaultBodyLimit::max(16 * 1024))
}

/// `GET /notifications/webpush`: whether browser push is available and the
/// public VAPID key. No subscription or private key is exposed. Personal
/// read gate: full sessions and `read_personal` credentials pass; empty,
/// generic, and read-only credentials fail closed.
pub async fn config(
    State(state): State<AppState>,
    auth: AuthContext,
    headers: HeaderMap,
    service: ServiceExtension,
) -> ApiResult<Json<WebpushConfigResponse>> {
    auth.require_scope("read_personal")?;
    let _ = state;
    let csrf_token = readable_csrf_token(&headers);
    match service.0.public_key().await {
        Ok(public_key) => Ok(Json(WebpushConfigResponse {
            enabled: true,
            public_key: Some(public_key),
            csrf_token,
        })),
        Err(WebpushError::Unavailable(_)) => Ok(Json(WebpushConfigResponse {
            enabled: false,
            public_key: None,
            csrf_token,
        })),
        Err(error) => Err(api_error(error)),
    }
}

/// `POST /users/{user}/webpush/subscription`: validate with a real test push,
/// then upsert only the target owner's row. Personal write gate: self-owned
/// writes require `update_personal` (foreign writes keep the generic
/// `update` gate); empty and read-only credentials fail closed either way.
pub async fn create_subscription(
    State(state): State<AppState>,
    auth: AuthContext,
    service: ServiceExtension,
    Path(user): Path<String>,
    Json(input): Json<SubscriptionInput>,
) -> ApiResult<StatusCode> {
    let target = resolve_target(&state, &auth, &user).await?;
    require_webpush_write_scope(&auth, target == auth.user.id)?;
    authorize_webpush(&state, &auth, target, Action::Create).await?;
    service
        .0
        .test_subscription(target, &input)
        .await
        .map_err(api_error)?;
    service
        .0
        .put_subscription(target, &input)
        .await
        .map_err(api_error)?;
    Ok(StatusCode::NO_CONTENT)
}

/// `DELETE /users/{user}/webpush/subscription`: owner-scoped delete behind
/// the personal write gate (self `update_personal`, foreign generic
/// `update`). A foreign endpoint is indistinguishable from an unknown
/// endpoint.
pub async fn delete_subscription(
    State(state): State<AppState>,
    auth: AuthContext,
    service: ServiceExtension,
    Path(user): Path<String>,
    Json(input): Json<DeleteSubscriptionInput>,
) -> ApiResult<StatusCode> {
    let target = resolve_target(&state, &auth, &user).await?;
    require_webpush_write_scope(&auth, target == auth.user.id)?;
    authorize_webpush(&state, &auth, target, Action::Delete).await?;
    service
        .0
        .delete_subscription(target, &input)
        .await
        .map_err(api_error)?;
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /users/{user}/webpush/test`: send a test to all of the target owner's
/// subscriptions, with the same pause and preference gates as queued delivery.
/// Personal write gate (self `update_personal`, foreign generic `update`):
/// empty and read-only credentials cannot trigger delivery.
pub async fn test_subscription(
    State(state): State<AppState>,
    auth: AuthContext,
    service: ServiceExtension,
    Path(user): Path<String>,
) -> ApiResult<StatusCode> {
    let target = resolve_target(&state, &auth, &user).await?;
    require_webpush_write_scope(&auth, target == auth.user.id)?;
    authorize_webpush(&state, &auth, target, Action::Create).await?;
    service
        .0
        .dispatch(target, "test-notification", &WebpushMessage::test())
        .await
        .map_err(api_error)?;
    Ok(StatusCode::NO_CONTENT)
}

/// Production extension type. A missing extension is reported by Axum rather
/// than causing a panic in a hand-built test router.
pub type ServiceExtension = Extension<Arc<WebpushService>>;

fn readable_csrf_token(headers: &HeaderMap) -> Option<String> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .find(|(name, _)| *name == "libredev_csrf")
        .map(|(_, value)| value.to_owned())
}

async fn resolve_target(state: &AppState, auth: &AuthContext, raw: &str) -> ApiResult<Uuid> {
    if raw == "me" {
        return Ok(auth.user.id);
    }
    let pool = backfill::pool(state)?;
    if let Ok(id) = Uuid::parse_str(raw) {
        let row = sqlx::query("SELECT id FROM users WHERE id = $1 AND deleted_at IS NULL")
            .bind(id)
            .fetch_optional(pool)
            .await
            .map_err(|error| backfill::internal("resolve Web Push user", &error))?;
        return row
            .map(|row| row.get("id"))
            .ok_or_else(|| ApiError::from(Error::not_found()));
    }
    let row = sqlx::query(
        "SELECT id FROM users WHERE lower(username) = lower($1) AND deleted_at IS NULL",
    )
    .bind(raw)
    .fetch_optional(pool)
    .await
    .map_err(|error| backfill::internal("resolve Web Push username", &error))?;
    row.map(|row| row.get("id"))
        .ok_or_else(|| ApiError::from(Error::not_found()))
}

/// RBAC for the Web Push surface. Self-addressed requests evaluate
/// `Action::UpdatePersonal` against the owner-scoped
/// `webpush_subscription` resource — the resolve-layer self-service floor
/// carries ordinary members and the engine still intersects with the
/// credential's token scope (a resource-allow-listed PAT cannot address
/// this ID-less collection, so it fails closed by design). Foreign targets
/// keep the ordinary-verb RBAC unchanged. The credential-scope gate is
/// applied by every handler entry before this runs.
async fn authorize_webpush(
    state: &AppState,
    auth: &AuthContext,
    target: Uuid,
    foreign_action: Action,
) -> ApiResult<()> {
    let authz = Authorizer::from_context(state, auth).await?;
    let resource = Resource::new("webpush_subscription").with_owner(target);
    if target == auth.user.id {
        return authz.require(Action::UpdatePersonal, &resource);
    }
    authz.require(foreign_action, &resource)
}

/// Credential gate for the subscription-mutating surface: self-addressed
/// writes require the narrow `update_personal` literal (the engine then
/// evaluates `Action::UpdatePersonal` through `authorize_webpush`), while
/// foreign writes keep the generic `update` gate plus the ordinary-verb
/// RBAC unchanged.
fn require_webpush_write_scope(auth: &AuthContext, self_target: bool) -> ApiResult<()> {
    if self_target {
        auth.require_scope("update_personal")
    } else {
        auth.require_scope("update")
    }
}

fn api_error(error: WebpushError) -> ApiError {
    let common = match error {
        WebpushError::Validation(detail) => Error::validation("Invalid Web Push subscription.")
            .with_validation("subscription", detail),
        WebpushError::Crypto(CryptoError::InvalidKey(detail)) => {
            Error::validation("Invalid Web Push subscription.")
                .with_validation("subscription", detail)
        }
        WebpushError::NotFound => Error::not_found(),
        WebpushError::Paused => {
            Error::unavailable("Notification delivery is paused by the deployment.")
        }
        WebpushError::Disabled => {
            Error::forbidden("This notification template is disabled for the recipient.")
        }
        WebpushError::Unavailable(detail) | WebpushError::Temporary(detail) => {
            Error::unavailable("Web Push delivery is temporarily unavailable.").with_detail(detail)
        }
        WebpushError::Permanent(detail) => {
            Error::internal("Web Push delivery was rejected.").with_detail(detail)
        }
        WebpushError::Crypto(detail) => {
            Error::internal("Web Push is not configured correctly.").with_detail(detail)
        }
        // No route performs rotation today (rotation is a confirmed operator
        // verb); the mapping exists so the honest configuration refusal can
        // never surface as an unclassified internal error.
        WebpushError::Configured => Error::unavailable(
            "The Web Push VAPID identity is fixed by server configuration. Remove the configured keys and restart to manage it as a stored identity.",
        ),
        WebpushError::Database => Error::internal("The Web Push operation could not be completed."),
    };
    ApiError::from(common)
}
