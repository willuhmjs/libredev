//! Workspace apps: registration, sharing, subdomain resolution, and the
//! signed-token seam the proxy enforces (spec 09).
//!
//! Four cooperating jobs live here:
//!
//! * **Registration and management** ([`handlers`]): the `/api/v1` CRUD
//!   for `workspace_apps` rows and workspace port shares. Rows are written
//!   on behalf of an agent's template; users PATCH sharing, healthcheck,
//!   and enablement.
//! * **Subdomain resolution** ([`subdomain`]): the pure, tested grammar for
//!   the leftmost label of `*.wildcard_domain`. Canonical form is
//!   `{slug}--{workspace}--{owner}` and `{port}{s?}--{agent}--{workspace}--{owner}`
//!   (spec 26 U1, spec 22 §3.7).
//! * **Tokens** ([`tokens`]): deployment-shared ES256 grants and sign-in
//!   tokens, derived from the deployment root and a rotatable app-key epoch.
//!   Sign-in JTI claims use the shared durable replay ledger (spec 09 "App
//!   tokens", spec 18 §1.18).
//! * **The proxy surface** ([`proxy`], [`listener`], [`serve`]): the
//!   wildcard-domain hop. `listener` classifies requests and owns the
//!   forwarded header/cookie contract; `serve` authorizes the open, mints
//!   and refreshes the grant cookie, and pumps bytes (HTTP/1.1 and
//!   WebSocket) over the [`proxy::AppDialBackend`] seam.
//!
//! Routing: [`routes`] and [`agent_routes`] merge into the API router (see
//! `router.rs`; the merge lines are recorded in this module's
//! `HANDOFFS.md`), and `proxy_guard` mounts outermost in `base_router`.
//! The JWKS is also mounted under `/api/v1` here, and the boot wave may
//! mirror it at the router root (same reasoning as the dial JWKS in
//! [`crate::terminal_auth`]).
//!
//! ## Sharing enforcement model
//!
//! `sharing_level` on the app row is the grant: `owner` (default),
//! `authenticated`, `organization`, `public`. Visibility is evaluated in
//! SQL ([`store`]): owner fast-path, then subdomain level rules, then
//! explicit `workspace_app_shares` rows. Deliberate sharing restriction
//! (spec 37 scoped dial grants): RBAC `connect` on the workspace gates
//! EVERY open, not just `owner`-level ones, so shares only decide
//! visibility/entry while `connect` decides every mesh dial; management
//! operations require `update` on the workspace. Path-based access below
//! the owner level is forced to owner level so path checks cannot be
//! bypassed through direct subdomain access (spec 09 "Access control");
//! the enforcement points are the visibility predicate plus the uniform
//! `connect` gate in [`handlers::host_token`] and
//! `serve::authorize_open`. Mesh dials additionally require an active
//! authenticated subject at scoped-grant mint; public/share-only rows
//! never authorize an anonymous or unrelated dial.

mod handlers;
mod listener;
mod proxy;
mod serve;
mod store;
mod subdomain;
mod tokens;

use axum::Router;
use axum::routing::{get, post};

use crate::AppState;

pub use proxy::{
    AGENT_MIN_LISTENING_PORT, APP_GRANT_COOKIE, AppAccess, AppDialBackend, AppRow,
    MeshAppDialBackend, ResolvedApp, ResolvedRef, UnavailableAppDialBackend, app_url_port,
    dial_service_name,
};
pub use serve::proxy_guard;
pub use subdomain::{AppTarget, ParsedAppHost, parse_app_host, parse_app_target, parse_subdomain};
pub use tokens::{
    APP_GRANT_AUDIENCE, APP_SIGNIN_AUDIENCE, APP_TOKEN_TTL, APP_TOKEN_TTL_MAX, AppGrantClaims,
    AppJtiSet, AppJwk, AppJwks, AppSigninClaims, AppTokenError, AppTokenRing, AppTokenSigner,
    parse_audience, verify_app_grant, verify_app_signin, verify_app_signin_shared,
};

/// The apps API, relative to `/api/v1` (the caller merges it under that
/// prefix, spec 02's route map).
pub fn routes() -> Router<AppState> {
    Router::new()
        // Agent-scoped registration and management.
        .route(
            "/agents/{agent_id}/apps",
            get(handlers::list_apps).post(handlers::create_app),
        )
        .route(
            "/agents/{agent_id}/apps/{slug}",
            get(handlers::get_app)
                .patch(handlers::update_app)
                .delete(handlers::delete_app),
        )
        // Port shares: explicit grants for ports the app registrations do
        // not cover (spec 02 names them under the workspace).
        .route(
            "/workspaces/{workspace_id}/port-shares",
            get(handlers::list_port_shares).post(handlers::upsert_port_share),
        )
        .route(
            "/workspaces/{workspace_id}/port-shares/{agent_name}/{port}",
            axum::routing::delete(handlers::delete_port_share),
        )
        // The browser-facing app-auth hops. `host-token` is spec 02's
        // broker endpoint: it authenticates the caller in the API's own
        // mechanism (session cookie or bearer token) and returns the
        // signed grant for the requested app host. `auth-redirect` is the
        // redirecting variant that hands a single-use sign-in token to the
        // app origin in the URL fragment.
        .route("/apps/host-token", post(handlers::host_token))
        .route(
            "/apps/auth-redirect",
            get(handlers::auth_redirect).post(handlers::auth_redirect),
        )
        // The proxy verifies grants against this key set. The JWKS
        // reflects the current ephemeral key; never cache it (same
        // discipline as the OIDC and dial-key endpoints).
        .merge(
            Router::new()
                .route("/apps/jwks.json", get(handlers::app_jwks))
                .layer(axum::middleware::from_fn(handlers::no_store)),
        )
}

/// The agent-facing app surface, merged alongside the agents lane's
/// `/agent/*` nest (spec 07 route family, app-domain handler). The
/// [`crate::agents::AuthenticatedAgent`] extractor resolves the token from
/// the agent service installed below.
pub(crate) fn agent_routes(state: &AppState) -> Router<AppState> {
    Router::new()
        .route("/agent/app-status", post(handlers::report_app_status))
        .layer(tower_http::add_extension::AddExtensionLayer::new(
            state.agents.clone(),
        ))
}
