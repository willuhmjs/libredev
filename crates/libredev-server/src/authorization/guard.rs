//! Request-scoped authorization extractor for handler adoption (spec 03
//! "the guard is the single funnel, mirroring `api.Authorize`", so route
//! coverage stays auditable by grepping one symbol: `Authorizer`).
//!
//! Adoption shape for handler lanes:
//!
//! ```text
//! async fn stop_workspace(
//!     State(state): State<AppState>,
//!     authz: Authorizer,           // authenticates and resolves grants
//!     Path(id): Path<Uuid>,
//! ) -> ApiResult<StatusCode> {
//!     let workspace = fetch_workspace(&state, id).await?; // facts first
//!     authz.require(
//!         Action::Stop,
//!         Resource::new(resources::WORKSPACE)
//!             .with_id(id)
//!             .with_owner(workspace.owner_id)
//!             .in_org(workspace.organization_id),
//!     )?;
//!     ...
//! }
//! ```

use axum::{
    extract::{FromRequestParts, Request},
    http::request::Parts,
    middleware::Next,
    response::IntoResponse,
};

use crate::{
    ApiError, AppState,
    authn::{AuthContext, middleware::require_session},
    authorization::{
        engine::Decision,
        model::{Action, Actor, Grant, Resource},
        resolve::Authz,
    },
};

/// An authenticated request's actor plus its resolved grants. Constructed
/// once per request by the axum extractor; evaluation itself is in-memory.
#[derive(Clone, Debug)]
pub struct Authorizer {
    actor: Actor,
    grants: Vec<Grant>,
}

impl Authorizer {
    /// Build from an already-authenticated context (paths that resolved the
    /// credential themselves, e.g. WebSocket upgrades).
    ///
    /// # Errors
    ///
    /// Returns a 500-shaped [`ApiError`] when the grant lookup fails; a
    /// lookup failure never authorizes.
    pub async fn from_context(state: &AppState, auth: &AuthContext) -> Result<Self, ApiError> {
        let mut resolved = Authz::from_state(state)
            .resolve_user(auth.user.id, auth_is_deployment_owner(auth))
            .await
            .map_err(super::resolve::ResolveError::into_api_error)?;
        // The credential's derived scope rides the actor so every
        // `require`/`decision` intersects roles with the token scope. Since
        // the plain-scope audit this covers every restricted credential,
        // not only allow-listed ones: a PAT's plain scopes intersect the
        // role decision (`read` never reaches a mutation, an empty scope
        // list reaches nothing), a resource allow-list further pins
        // concrete ids, and only a `libredev:all` credential with no
        // allow-list (browser sessions, full-scope owner PATs) rides free
        // with `None`.
        resolved.actor.scope = auth.authorization_scope();
        Ok(Self {
            actor: resolved.actor,
            grants: resolved.grants,
        })
    }

    #[must_use]
    pub fn actor(&self) -> &Actor {
        &self.actor
    }

    /// The actor's id (the authenticated user).
    #[must_use]
    pub fn actor_id(&self) -> uuid::Uuid {
        self.actor.id
    }

    /// True for the coarse deployment-owner bit.
    #[must_use]
    pub fn is_deployment_owner(&self) -> bool {
        self.actor.deployment_owner
    }

    /// Full decision for `action` on `resource` (never fails; grant lookup
    /// already happened at extraction).
    #[must_use]
    pub fn decision(&self, action: Action, resource: &Resource) -> Decision {
        crate::authorization::engine::evaluate(&self.actor, &self.grants, action, resource)
    }

    /// The single funnel: Ok(()) on Allow, the canonical generic 403 on
    /// Deny. Denial details go to structured logs, never to the client
    /// (spec 03: the wire body must not leak which resources exist or which
    /// grant refused).
    ///
    /// # Errors
    ///
    /// Returns the generic forbidden envelope when the decision denies.
    pub fn require(&self, action: Action, resource: &Resource) -> Result<(), ApiError> {
        match self.decision(action, resource) {
            Decision::Allow => Ok(()),
            Decision::Deny(reason) => {
                tracing::debug!(
                    actor = %self.actor.id,
                    action = action.as_str(),
                    resource_type = %resource.resource_type,
                    resource_id = resource.id.map(|id| id.to_string()).as_deref().unwrap_or(""),
                    denial = %reason.detail,
                    "authorization denied"
                );
                Err(ApiError::from(libredev_common::Error::forbidden(
                    "You do not have permission to perform this action.",
                )))
            }
        }
    }
}

fn auth_is_deployment_owner(auth: &AuthContext) -> bool {
    auth.user.role == crate::authn::store::Role::Owner
}

impl FromRequestParts<AppState> for Authorizer {
    type Rejection = ApiError;

    #[allow(clippy::unused_async_trait_impl)]
    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let service =
            <crate::authn::AuthService as FromRequestParts<AppState>>::from_request_parts(
                parts, state,
            )
            .await?;
        let auth = require_session(&service, parts).await?;
        Self::from_context(state, &auth).await
    }
}

/// Middleware variant for route groups where every handler needs the same
/// coarse check without each taking the extractor. The shared
/// [`Resource`] is a type-set resource (no id/owner), matching create/list
/// gating; per-object checks remain in handlers via [`Authorizer::require`].
pub async fn require_action_middleware(
    state: AppState,
    action: Action,
    resource: Resource,
    request: Request,
    next: Next,
) -> impl IntoResponse {
    let (mut parts, body) = request.into_parts();
    match Authorizer::from_request_parts(&mut parts, &state).await {
        Ok(authorizer) => match authorizer.decision(action, &resource) {
            Decision::Allow => {
                let request = Request::from_parts(parts, body);
                next.run(request).await
            }
            Decision::Deny(_) => ApiError::from(libredev_common::Error::forbidden(
                "You do not have permission to perform this action.",
            ))
            .into_response(),
        },
        Err(error) => error.into_response(),
    }
}
