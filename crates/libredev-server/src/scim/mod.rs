//! SCIM 2.0 user provisioning and deprovisioning (RFC 7644) at
//! `/api/v1/scim/v2`.
//!
//! The surface is header-authenticated with a shared token configured via
//! `scim.api_key` / `LIBREDEV_SCIM_API_KEY` (see [`libredev_config::ScimConfig`]).
//! Without a token the router stays mounted but every request answers the
//! SCIM-shaped 404 (`application/scim+json` error envelope) so identity
//! providers get an actionable JSON answer instead of an HTML fallback.
//!
//! SCIM is a provisioning *view* over the existing identity model, not a
//! second one: users live in `users` (created through the same store
//! primitives as the admin API), organization membership goes through
//! `organization_members`, suspension goes through the same status trail
//! and session revocation as `PUT /users/{user}/status/suspend`, and every
//! mutation commits an `audit_logs` row on its own transaction tagged
//! `automatic_subsystem = "scim"`. The only new state is the SCIM
//! `externalId` anchor in `scim_user_links` (migration 0039), which makes
//! create idempotent and re-provisioning after deprovisioning recoverable.
//!
//! Behavioral notes (independently implemented from the public RFCs):
//!
//! - `DELETE` deprovisions by *suspending* (with full session revocation),
//!   never deleting the identity row; `active:false` does the same, and
//!   `active:true` reactivates.
//! - The directory is scoped to one organization (`scim.organization`,
//!   default organization when unset): reads, lists, and mutations only
//!   reach that organization's members, so a leaked SCIM token cannot see
//!   or touch users outside its directory.
//! - Errors follow RFC 7644 section 3.12: the
//!   `urn:ietf:params:scim:api:messages:2.0:Error` envelope with a string
//!   `status` and, where the spec defines one, a `scimType`.
//!
//! This lane deliberately does not touch the continuous IdP-sync
//! reconciliation code; both write through the shared `users` store.

pub mod auth;
pub mod error;
pub mod filter;
pub mod handlers;
pub(crate) mod model;
pub(crate) mod service;
pub(crate) mod store;

use axum::{
    Router,
    extract::{Request, State},
    middleware::{Next, from_fn_with_state},
    response::IntoResponse,
};

use crate::{ApiError, AppState};

/// Items-per-page ceiling advertised in `ServiceProviderConfig.filter` and
/// enforced by clamping an over-large `count`.
pub(crate) const SCIM_MAX_RESULTS: i64 = 200;
/// Items-per-page default when the request omits `count`.
pub(crate) const SCIM_DEFAULT_RESULTS: i64 = 100;

/// Mount the SCIM surface relative to `/api/v1`. The `/scim` nest carries
/// its own header-authentication gate and a `scim+json` fallback, so no
/// path under `/scim` can escape either.
pub fn routes(state: &AppState) -> Router<AppState> {
    Router::new().nest(
        "/scim",
        Router::new()
            .route(
                "/v2/Users",
                axum::routing::get(handlers::list_users).post(handlers::create_user),
            )
            .route(
                "/v2/Users/{id}",
                axum::routing::get(handlers::get_user)
                    .put(handlers::replace_user)
                    .patch(handlers::patch_user)
                    .delete(handlers::delete_user),
            )
            .route(
                "/v2/ServiceProviderConfig",
                axum::routing::get(handlers::service_provider_config),
            )
            .route(
                "/v2/ResourceTypes",
                axum::routing::get(handlers::resource_types),
            )
            .route(
                "/v2/ResourceTypes/{name}",
                axum::routing::get(handlers::resource_type),
            )
            .route("/v2/Schemas", axum::routing::get(handlers::schemas))
            .route("/v2/Schemas/{id}", axum::routing::get(handlers::schema))
            .route("/v2/Bulk", axum::routing::post(handlers::bulk))
            // axum discards a nested router's own `fallback` (the parent
            // answers unmatched nested paths with its plain 404), so the
            // SCIM-shaped 404 rides explicit catch-all routes instead —
            // static and parameterized routes above keep their priority.
            .route("/v2/{*rest}", axum::routing::any(handlers::scim_fallback))
            .route("/{*rest}", axum::routing::any(handlers::scim_fallback))
            .fallback(handlers::scim_fallback)
            .layer(from_fn_with_state(state.clone(), scim_gate)),
    )
}

/// Header-authentication gate for the whole `/scim` tree, and the
/// "SCIM is disabled" posture when no shared token is configured. Both
/// answers are SCIM-shaped so identity providers can parse them.
async fn scim_gate(
    State(state): State<AppState>,
    request: Request,
    next: Next,
) -> axum::response::Response {
    let configured = state
        .config
        .scim
        .as_ref()
        .filter(|scim| !scim.api_key.is_empty());
    let Some(configured) = configured else {
        tracing::debug!("SCIM request rejected: provisioning is disabled");
        return error::ScimError::disabled().into_response();
    };
    if !auth::authorize(configured, request.headers()) {
        tracing::debug!("SCIM request rejected: shared token did not match");
        return error::ScimError::unauthorized().into_response();
    }
    next.run(request).await
}

/// Database handle or the honest 503 shape (SCIM, like the users surface,
/// never runs against the memory-only development assembly).
pub(crate) fn pool(state: &AppState) -> Result<&sqlx::PgPool, ApiError> {
    crate::users::pool(state)
}

/// Internal-failure helper mirroring the users lane's wording so store
/// errors keep one shape across both surfaces.
pub(crate) fn internal(context: &str, error: &sqlx::Error) -> ApiError {
    tracing::warn!(%error, context, "scim query failed");
    ApiError::from(
        libredev_common::Error::internal("The request could not be completed.")
            .with_detail(format!("{context}: {error}")),
    )
}

/// The media type every SCIM response (success and error) carries, per
/// RFC 7644 section 3.1.
pub(crate) const SCIM_CONTENT_TYPE: &str = "application/scim+json";
