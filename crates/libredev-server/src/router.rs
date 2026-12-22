//! Router assembly: the base router, the `/api/v1` merge point, and the
//! middleware chain order.
//!
//! `base_router` owns the middleware chain, unauthenticated probes, and 404
//! fallback envelope. `api_router` merges the domain routers under `/api/v1`.
//! The `base_router` signature and the middleware order below are shared
//! contracts for the server and its domain modules.

use axum::{
    Router,
    extract::{Request, State},
    http::Method,
    http::StatusCode,
    middleware::{Next, from_fn, from_fn_with_state},
    routing::{get, post},
};
use tower_http::add_extension::AddExtensionLayer;

use crate::{
    AppState, embedded, health,
    middleware::{
        self,
        csrf::csrf_guard,
        metrics::http_metrics,
        rate_limit::rate_limit,
        real_ip::{self, Cidr, TrustedProxies},
        request_id::{RequestIdExt, request_id},
        security_headers::{csp_report, security_headers},
    },
};

/// The full server router: probes, `/api/v1`, fallback, middleware chain.
///
/// Middleware order, outermost first:
///
/// 1. `request_id` mints/reuses the request id and stamps envelope bodies.
/// 2. CORS (only relevant when a wildcard domain is configured).
/// 3. Security headers (CSP etc.) on every response.
/// 4. HTTP metrics (counts everything, including 429s and rejections).
/// 5. Real client IP resolution from trusted proxies (feeds rate limiting).
/// 6. Per-caller rate limit (512/min default, spec 17 section 1.9).
/// 7. CSRF matcher for cookie-authenticated state changes.
pub fn base_router(state: AppState) -> Router {
    // One per-caller budget for the whole listener: the middleware chain
    // and the app-proxy guard (below) share this instance so an app
    // hammering a workspace app cannot spend a fresh budget on the API.
    let limiter = state.rate_limiter.clone();
    let trusted = TrustedProxies(
        state
            .config
            .trusted_proxies
            .iter()
            .map(|net| match net.addr() {
                std::net::IpAddr::V4(addr) => Cidr::V4 {
                    addr,
                    prefix: net.prefix_len(),
                },
                std::net::IpAddr::V6(addr) => Cidr::V6 {
                    addr,
                    prefix: net.prefix_len(),
                },
            })
            .collect(),
    );
    let cors = middleware::cors::cors_layer(&state);
    // Dial-key JWKS (spec 37): agents fetch the verification key before the
    // dial, so this sits at the root outside auth (and outside `/api/v1`).
    let dial_keys = state
        .dial_minter
        .clone()
        .map_or_else(Router::new, crate::terminal_auth::dial_keys_routes);

    let rotation = state.rotation_metrics.clone();
    let site = embedded::site_assets();
    let fallback = site
        .as_ref()
        .map_or_else(embedded::api_fallback_service, |assets| {
            assets.fallback.clone()
        });
    let app = Router::new()
        .route("/healthz", get(health::healthz))
        .route("/readyz", get(health::readyz))
        .merge(dial_keys)
        .nest("/api/v1", api_router(&state))
        // OAuth2 provider data plane (spec 10): `/oauth2/{authorize,tokens,
        // revoke}` answer RFC 6749 shapes, not the spec-17 envelope, so they
        // sit outside `/api/v1` but still inside the CSRF guard.
        .nest(
            "/oauth2",
            crate::oauth2::oauth2_provider_router(state.auth.clone()),
        )
        // RFC 8414 authorization-server metadata at the spec-fixed root
        // path (spec 02 "OAuth2 provider" row; audit G4). Public GET;
        // the document answers `Cache-Control: no-store`.
        .merge(crate::oauth2::oauth2_wellknown_router(state.auth.clone()))
        .fallback_service(fallback)
        .layer(from_fn(csrf_guard))
        .layer(from_fn(move |req: Request, next: Next| {
            rate_limit(limiter.clone(), req, next)
        }))
        .layer(from_fn(real_ip::real_ip))
        .layer(AddExtensionLayer::new(trusted))
        .layer(from_fn_with_state(state.clone(), http_metrics))
        .layer(from_fn(security_headers))
        .layer(cors)
        .layer(from_fn(request_id))
        // Outermost: wildcard-domain app traffic is answered before the
        // dashboard's CSP/CSRF/security-header chain (an app origin is not
        // the dashboard's document); everything else falls through. The
        // guard draws from the same `limiter` instance as step 6.
        .layer(from_fn_with_state(state.clone(), crate::apps::proxy_guard))
        .with_state(state);
    // Rotation admin view reports live counters when boot installed them
    // (rotation lane HANDOFFS item 4).
    let app = match rotation {
        Some(rotation) => app.layer(axum::Extension(rotation)),
        None => app,
    };
    // Outermost: the web surface's hash-extended CSP, visible to
    // `security_headers` below; absent when no bundle is mounted.
    match site {
        Some(site) => app.layer(axum::Extension(site.csp)),
        None => app,
    }
}

/// Everything under `/api/v1`. Public routes are listed before the merged
/// authenticated domain routes.
pub fn api_router(state: &AppState) -> Router<AppState> {
    api_router_with_auth(state, state.auth.clone())
}

/// Assembles the API with an explicit authentication service.
pub fn api_router_with_auth(state: &AppState, auth: crate::authn::AuthService) -> Router<AppState> {
    let api = Router::new()
        // System identity answers locally from build-time environment.
        .route("/buildinfo", get(buildinfo))
        // Sectioned health report (spec 17 section 2.2).
        .route("/health", get(health::health_report))
        // CSP violation reports (spec 18 item 9): the `report-uri` target of
        // the emitted policy. Public by design (violations fire pre-login),
        // CSRF-exempt via `CSP_REPORT_PATH`, size-capped and lenient inside
        // the handler, and charged to the shared caller budget by the chain.
        .route("/csp-report", post(csp_report))
        // Domain routes use paths relative to `/api/v1`.
        .merge(auth_routes(auth.clone()))
        // Token-key rotation admin surface (spec 35 P5): three new paths,
        // authorization and audit inside the handlers.
        .merge(crate::authn::rotation::router())
        // Provider login surface exists only when a provider is configured.
        .merge(crate::oidc::oidc_routes_for(state, &auth).unwrap_or_default())
        .merge(users_routes())
        .merge(workspaces_routes())
        // Quota policy reads/edits and the enforcement module's API half
        // (R3.2); enforcement itself rides inside the build paths above.
        .merge(crate::quotas::routes())
        // Prebuild pools and the claim endpoint (R4.1): pool CRUD under the
        // template tree, `POST /workspaces/claim-prebuild`, and the status
        // surface; the reconciler itself is a sweeper task (boot handoff).
        .merge(crate::prebuilds::handlers::routes())
        .merge(agent_routes(state))
        // Devcontainer control plane (spec 38 section 18): parent-agent
        // scoped reads plus the recreate/delete verbs. The agent-facing
        // bootstrap consume and reserved-log-source rejection ride the
        // agents lane's /agent/* surface (store seams, DC-AGENT/BOOT).
        .merge(crate::devcontainers::routes())
        .merge(crate::terminal::terminal_routes())
        .merge(crate::ssh::routes())
        .merge(admin_routes())
        .merge(backfill_routes())
        // R2 notification inbox: unread count and the mark-read verb
        // alias (list and POST read stay on the backfill router above;
        // no method+path overlap with it).
        .merge(crate::notify::routes())
        // Realtime streams (spec 21): workspace events + notifications,
        // SSE with exact `Last-Event-ID` resume plus WebSocket twins. Auth
        // and RBAC run per request inside the handlers.
        .merge(crate::realtime::routes())
        // Replica registry health (spec 21 section 2.6): deployment-owner only;
        // reads the membership `nodes` rows behind the same liveness predicate.
        .merge(crate::scheduler::replicas::routes())
        .merge(debug_routes())
        .merge(mesh_routes())
        // OAuth2 provider management API (spec 10). The browser-facing
        // `/oauth2/{authorize,tokens,revoke}` endpoints nest at the root in
        // [`base_router`].
        .merge(crate::oauth2::oauth2_api_router())
        // External applications surface: registration, links, and the
        // launch-proxy routes the signed-in browser hits.
        .merge(crate::apps::routes())
        // Agent-reported app health (`/agent/app-status`, spec 07 route
        // family, app-domain handler): merged next to the agents lane's
        // `/agent` nest, carrying its own agent-service extension.
        .merge(crate::apps::agent_routes(state))
        // RBAC check endpoint (spec 03): real owner/org/ACL facts once a
        // pool exists, fail-closed probe without one.
        .merge(match &state.db {
            Some(pool) => crate::authorization::authorization_router_with(std::sync::Arc::new(
                crate::authorization::SqlResourceProbe::new(pool.clone()),
            )),
            None => crate::authorization::authorization_router(),
        });
    // Real MFA surface (spec 35 P2): enroll/verify/disable plus passkey
    // registration and login. Boot always wires `state.mfa` (build_mfa
    // returns Some), so these paths are live in production; the None arm
    // keeps hand-built test states mountable without the service.
    let api = match &state.mfa {
        Some(service) => api.merge(crate::mfa::mfa_router(service.clone())),
        None => api,
    };
    api.layer(AddExtensionLayer::new(auth))
        .with_state(state.clone())
}

/// Authentication routes and their shared service extension.
pub fn auth_routes(auth: crate::authn::AuthService) -> Router<AppState> {
    crate::authn::auth_router(auth)
}

/// User, organization, group, and role routes.
pub fn users_routes() -> Router<AppState> {
    crate::users::routes()
}

/// Workspace, template, and build routes: `/workspaces`, `/templates`,
/// and the build/job surfaces under those same trees.
pub fn workspaces_routes() -> Router<AppState> {
    crate::workspaces::routes()
        .merge(crate::builds::routes())
        .merge(crate::templates::templates_routes())
}

/// Backfill inspection surface (spec 26 migration endpoints).
pub fn backfill_routes() -> Router<AppState> {
    crate::backfill::backfill_router()
}

/// Agent control API routes under `/agent/*` (spec 07), mounted with the
/// state's verification ring. `crate::agents::agent_routes_default` keeps a
/// dev-ring variant for tests that build their own service.
pub fn agent_routes(state: &AppState) -> Router<AppState> {
    crate::agents::agent_routes(state.agents.clone())
}

/// Audit search, settings, notifications, and vault routes.
pub fn admin_routes() -> Router<AppState> {
    crate::audit::audit_router()
}

/// Operator debug surface placeholder: currently empty. `OpenAPI` ships as
/// the generated `openapi.json` snapshot (xtask), and the ops health and
/// metrics listeners serve their own ports (spec 17 section 2.6), not
/// this router.
pub fn debug_routes() -> Router<AppState> {
    Router::new()
}

/// Mesh coordination, relay-token, and relay WebSocket routes (specs 08/22).
pub fn mesh_routes() -> Router<AppState> {
    crate::mesh::mesh_routes()
}

/// `GET /api/v1/buildinfo`: local build identity from the canonical
/// `libredev_common::buildinfo::BuildInfo`, enriched with the runtime
/// access URL, zero outbound calls (spec 17 section 2.8).
async fn buildinfo(
    State(state): State<AppState>,
    RequestIdExt(_request_id): RequestIdExt,
) -> axum::Json<libredev_types::LocalBuildInfo> {
    let build = libredev_common::buildinfo::BuildInfo::current();
    // Reachability answer for clients: the configured access URL when the
    // operator set one, the listening address in its place otherwise.
    let external_url = state.config.access_url.as_ref().map_or_else(
        || format!("http://{}", state.config.http_address),
        ToString::to_string,
    );
    axum::Json(libredev_types::LocalBuildInfo {
        version: build.version,
        commit: build.commit,
        build_time: build.build_time,
        dirty: build.dirty,
        target_os: build.target_os,
        target_arch: build.target_arch,
        agent_api_version: build.agent_api_version,
        provisioner_api_version: build.provisioner_api_version,
        external_url,
    })
}

/// Methods CSRF guards (spec 10 section "CSRF strategy"): everything that is
/// not a safe method and not a CORS preflight.
#[must_use]
pub const fn is_state_changing(method: &Method) -> bool {
    !matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS)
}

/// Response status for "server is draining" answers (`/readyz` and new WS
/// upgrades during drain).
pub const DRAINING_STATUS: StatusCode = StatusCode::SERVICE_UNAVAILABLE;
