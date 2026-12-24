//! RBAC authorization engine and the `authorization/check` endpoint
//! (spec 03; route base per spec 26 A2; `role_grants` rows as permission
//! authority per spec 26 DB4).
//!
//! Layout:
//!
//! - [`model`]: actions, leveled grants, actors, resources, scopes, ACLs.
//! - [`engine`]: the pure evaluator. Highest voting level decides; within a
//!   level deny beats allow beats abstain. Owner-scoped levels fire only on
//!   owned resources; org rules fire only in organizations the actor is a
//!   member of. Default deny.
//! - [`resolve`]: `roles` + `role_assignments` + `role_grants` resolution
//!   with a process-wide cache (global epoch plus 60s TTL backstop).
//!   [`resolve::invalidate_role_cache`] is the invalidation entry point for
//!   every role/assignment writer; there are no background jobs.
//! - [`guard`]: the per-request [`guard::Authorizer`] extractor, the single
//!   funnel handlers should call (`Authorizer::require`).
//! - [`api`]: `GET`/`POST /api/v1/authorization/check` contract tests hit.
//! - [`system`]: the greppable `as_system_restricted` bypass marker
//!   (spec 18 item 17) and the synthetic system-actor grant registry.
//! - [`probe`]: owner/org/ACL fact lookup seam for id-bearing checks.
//!
//! Wiring (orchestrator-owned, mirroring the terminal/mesh lanes): merge
//! [`authorization_router`] into the route list of
//! `router::api_router_with_auth` *before* its `AddExtensionLayer::new(auth)`
//! so the request-scoped [`guard::Authorizer`] and the check handlers see the
//! `AuthService` extension (or merge alongside the assembled router and add
//! an `axum::Extension(auth_service)` layer yourself, as the lane tests do),
//! and keep `pub mod authorization;` in `lib.rs` (this lane declares it, see
//! report).

pub mod api;
pub mod engine;
pub mod guard;
pub mod model;
pub mod probe;
pub mod resolve;
pub mod system;

use std::sync::Arc;

use axum::Router;

pub use api::{CheckQuery, CheckRequest, CheckResponse, get_check, post_check};
pub use engine::{Decision, DenialKind, DenialReason, evaluate};
pub use guard::Authorizer;
pub use model::{Acl, Action, Actor, ActorKind, Effect, Grant, Level, Resource, Scope, resources};
pub use probe::{NoResourceProbe, ProbeError, ResourceFacts, ResourceProbe, SqlResourceProbe};
pub use resolve::{
    Authz, ROLE_CACHE_TTL, ResolveError, ResolvedActor, adopt_shared_role_epoch,
    invalidate_role_cache,
};
pub use system::{
    DbActor, SystemRestricted, as_system_restricted, authorize_system, system_grants,
};

use crate::AppState;

/// Build the `authorization/check` routes relative to `/api/v1` with the
/// fail-closed probe (id-bearing checks deny until a probe is wired).
pub fn authorization_router() -> Router<AppState> {
    authorization_router_with(Arc::new(NoResourceProbe))
}

/// Build the routes with an explicit resource-probe implementation (tests
/// and production wiring pass [`SqlResourceProbe`] or a domain probe).
pub fn authorization_router_with(probe: Arc<dyn ResourceProbe>) -> Router<AppState> {
    Router::new()
        .route(
            "/authorization/check",
            axum::routing::get(get_check).post(post_check),
        )
        .layer(axum::Extension(probe))
}

/// Merge the authorization routes into an existing API router.
pub fn mount(router: Router<AppState>) -> Router<AppState> {
    router.merge(authorization_router())
}
