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
use serde::Serialize;
use tower_http::add_extension::AddExtensionLayer;

use crate::{
    AppState, embedded, health,
    middleware::{
        self,
        canonicalization::{CanonicalPolicy, canonicalize},
        csrf::csrf_guard,
        metrics::http_metrics,
        proxy_trust::ProxyTrust,
        rate_limit::rate_limit,
        real_ip,
        request_id::{RequestIdExt, request_id},
        security_headers::{HstsPolicy, csp_report, security_headers},
        timeouts::{HttpTimeouts, http_timeouts},
    },
};

/// The full server router: probes, `/api/v1`, fallback, middleware chain.
///
/// Middleware order, outermost first:
///
/// 1. HTTP read/write/idle deadlines.
/// 2. Canonical access-URL host/scheme redirects and protocol exceptions.
/// 3. Wildcard/path workspace app proxy guard.
/// 4. `request_id` mints/reuses the request id and stamps envelope bodies.
/// 5. CORS (only relevant when a wildcard domain is configured).
/// 6. Security headers (CSP etc.) on every response.
/// 7. HTTP metrics (counts everything, including 429s and rejections).
/// 8. Real client IP resolution from trusted proxies (feeds rate limiting).
/// 9. Per-caller rate limit (512/min default, spec 17 section 1.9).
/// 10. CSRF matcher for cookie-authenticated state changes.
pub fn base_router(state: AppState) -> Router {
    // One per-caller budget for the whole listener: the middleware chain
    // and the app-proxy guard (below) share this instance so an app
    // hammering a workspace app cannot spend a fresh budget on the API.
    let limiter = state.rate_limiter.clone();
    let trusted = ProxyTrust::from_config(state.config.as_ref());
    let canonical_policy = CanonicalPolicy::from_config(state.config.as_ref());
    let http_timeouts = HttpTimeouts::from_config(&state.config.http);
    let cors = middleware::cors::cors_layer(&state);
    // Validate once at assembly. Invalid HSTS configuration fails closed by
    // withholding the header; it must never produce a partial projection.
    let hsts = match state.config.tls.as_ref() {
        Some(tls) => match HstsPolicy::from_tls_config(tls) {
            Ok(policy) => policy,
            Err(error) => {
                tracing::error!(%error, "invalid HSTS configuration; HSTS disabled");
                None
            }
        },
        None => None,
    };
    // Dial-key JWKS (spec 37): agents fetch the verification key before the
    // dial, so this sits at the root outside auth (and outside `/api/v1`).
    let dial_keys = state
        .dial_minter
        .clone()
        .map_or_else(Router::new, crate::terminal_auth::dial_keys_routes);

    let rotation = state.rotation_metrics.clone();
    let csp_additions = state.csp_additions.clone();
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
        // Public deployment-local CLI installer and its manifest-approved
        // artifact bytes. These routes remain inside the existing security,
        // canonicalization, CSRF, and rate-limit middleware chain.
        .merge(embedded::cli_install::routes())
        .nest("/api/v1", api_router(&state))
        // OAuth2 provider data plane (spec 10): `/oauth2/{authorize,tokens,
        // revoke}` answer RFC 6749 shapes, not the spec-17 envelope, so they
        // sit outside `/api/v1` but still inside the CSRF guard.
        .nest(
            "/oauth2",
            crate::oauth2::oauth2_provider_router(&state, state.auth.clone()),
        )
        // RFC 8414 authorization-server metadata at the spec-fixed root
        // path (spec 02 "OAuth2 provider" row; audit G4). Public GET;
        // the document answers `Cache-Control: no-store`.
        .merge(crate::oauth2::oauth2_wellknown_router(
            &state,
            state.auth.clone(),
        ))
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
        // Wildcard-domain app traffic is answered before the dashboard's
        // CSP/CSRF/security-header chain (an app origin is not the dashboard's
        // document); canonicalization and deadlines remain outside this guard.
        // The guard draws from the same `limiter` instance as step 9.
        .layer(from_fn_with_state(state.clone(), crate::apps::proxy_guard))
        // Canonicalization and deadlines are outer to application routing. The
        // serving loop inserts per-connection timeout state and, only on the
        // dedicated plain listener, the RedirectOnly marker.
        .layer(from_fn_with_state(canonical_policy, canonicalize))
        .layer(from_fn_with_state(http_timeouts, http_timeouts))
        .with_state(state);
    // This outer extension is visible to the security_headers middleware and
    // carries only the validated projection, never the raw option list.
    let app = match hsts {
        Some(policy) => app.layer(axum::Extension(policy)),
        None => app,
    };
    // Additive CSP origins validated at boot (`reports/additive-csp-policy-
    // configuration.md`): like HSTS above, the extension is installed only
    // when a non-empty policy exists, so the default header remains
    // byte-identical to the pre-lane baseline.
    let app = match csp_additions {
        Some(policy) => app.layer(axum::Extension(policy)),
        None => app,
    };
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
    let webpush = std::sync::Arc::new(crate::webpush::WebpushService::from_state(state));
    // Share one identity store between the conditional owner routes and the
    // always-mounted administrator read. In memory-only deployments this is
    // essential: constructing a second store would make the two views disagree.
    let identities = crate::oidc::handlers::identity_store(state, &auth);
    let api = Router::new()
        // System identity answers locally from build-time environment.
        .route("/buildinfo", get(buildinfo))
        // Public, credential-free CLI installation metadata. Artifact URLs
        // are empty unless the embedded release passed all integrity checks.
        .route("/cli-install", get(embedded::cli_install::metadata))
        // Sectioned health report (spec 17 section 2.2).
        .route("/health", get(health::health_report))
        // CSP violation reports (spec 18 item 9): the `report-uri` target of
        // the emitted policy. Public by design (violations fire pre-login),
        // CSRF-exempt via `CSP_REPORT_PATH`, size-capped and lenient inside
        // the handler, and charged to the shared caller budget by the chain.
        .route("/csp-report", post(csp_report))
        // Domain routes use paths relative to `/api/v1`.
        .merge(auth_routes(auth.clone()))
        // Per-user external Git OAuth links (independent of OIDC login).
        .merge(crate::external_auth::routes())
        // Token-key rotation admin surface (spec 35 P5): three new paths,
        // authorization and audit inside the handlers.
        .merge(crate::authn::rotation::router())
        // Provider login surface exists only when a provider is configured.
        .merge(
            crate::oidc::handlers::oidc_routes_for_with_identities(
                state,
                &auth,
                identities.clone(),
            )
            .unwrap_or_default(),
        )
        // GitHub relying-party sign-in (distinct from the external-auth
        // linking surface above): conditional browser handoff + device pair.
        .merge(crate::github_auth::github_routes_for(state, &auth).unwrap_or_default())
        .merge(users_routes())
        // Coder Agents provider/credential and chat/message/ACL surfaces.
        // Run/replay, attachment, MCP, and skill families remain unmounted.
        .merge(crate::coder_agents::provider_routes())
        .merge(crate::coder_agents::chat_routes())
        // SCIM 2.0 provisioning surface (RFC 7644): header-authenticated
        // user create/read/list/replace/patch/delete under `/scim/v2`,
        // gated inside its own nest so a disabled deployment answers a
        // SCIM-shaped 404 instead of the HTML fallback.
        .merge(crate::scim::routes(state))
        .merge(crate::git_ssh::routes())
        .merge(crate::secrets::http::routes())
        .merge(workspaces_routes())
        // Quota policy reads/edits and the enforcement module's API half
        // (R3.2); enforcement itself rides inside the build paths above.
        .merge(crate::quotas::routes())
        // Prebuild pools and the claim endpoint (R4.1): pool CRUD under the
        // template tree, `POST /workspaces/claim-prebuild`, and the status
        // surface; the reconciler itself is a sweeper task (boot handoff).
        .merge(crate::prebuilds::handlers::routes())
        // Core provisioner administration (daemon inventory + job
        // list/details/cancel) plus self-hosted scoped provisioner-key
        // CRUD (mint with one-time token, list, revoke).
        .merge(crate::provisioners::routes())
        .merge(crate::provisioners::key_routes())
        // Self-hosted workspace proxies: inventory CRUD (mint with one-time
        // `ldv_px_` credential, list, detail, revoke) plus the `me` plane
        // (register/heartbeat/deregister) the proxy daemon authenticates
        // with its own credential — no session is involved there.
        .merge(crate::workspace_proxy::routes())
        .merge(agent_routes(state))
        // User-facing agent startup/shutdown log reads (client contract
        // `GET /agents/{id}/startup-logs`): workspace-read RBAC over the
        // agent API's existing log ingestion, with cursor resume.
        .merge(crate::agents::startup_log_routes())
        // Authorized agent detail read plus the reported-metadata SSE watch
        // (same workspace-read gate, shared agent projection).
        .merge(crate::agents::agent_detail_routes())
        // Public external-agent install scripts/binaries (the copyable
        // dashboard install command pipes these; no secret in the script).
        .merge(crate::workspaces::external_agent::init_script_routes())
        // Agent Firewall management and decision-trail reads (spec 15
        // governed design): versioned org policy under `agent_firewall`
        // RBAC, sessions/decisions under owner/auditor RBAC. The agent
        // half (`/agent/firewall/*`) merges below with its token service.
        .merge(crate::firewall::routes())
        // Organization workspace-sharing policy (`none` / `everyone` /
        // `service_accounts`) behind organization RBAC; the mode gates the
        // workspace permission mutations and a stricter mode transactionally
        // revokes the ACLs it no longer permits.
        .merge(crate::sharing_policy::routes())
        // Self-hosted connection-log reads over `connection_logs`: one
        // filtered, owner/auditor-scoped GET (`/connectionlog`); the row
        // writers stay in the agents and terminal lanes.
        .merge(crate::connectionlog::routes())
        // Devcontainer control plane (spec 38 section 18): parent-agent
        // scoped reads plus the recreate/delete verbs. The agent-facing
        // bootstrap consume and reserved-log-source rejection ride the
        // agents lane's /agent/* surface (store seams, DC-AGENT/BOOT).
        .merge(crate::devcontainers::routes())
        .merge(crate::terminal::terminal_routes())
        .merge(crate::ssh::routes())
        // TCP port-forward tunnel and agent listening-port reads (spec 09
        // Ports surface): workspace `connect` gated, `tcp.v1` scoped dials.
        .merge(crate::portforward::routes())
        .merge(crate::ports_stream::routes())
        .merge(admin_routes())
        .merge(backfill_routes())
        // R2 notification inbox: unread count and the mark-read verb
        // alias (list and POST read stay on the backfill router above;
        // no method+path overlap with it).
        .merge(crate::notify::routes())
        // Browser Web Push subscriptions, VAPID config, and owner-scoped tests.
        .merge(crate::webpush::routes())
        // Realtime streams (spec 21): workspace events + notifications,
        // SSE with exact `Last-Event-ID` resume plus WebSocket twins. Auth
        // and RBAC run per request inside the handlers.
        .merge(crate::realtime::routes())
        // Replica registry health (spec 21 section 2.6): deployment-owner only;
        // reads the membership `nodes` rows behind the same liveness predicate.
        .merge(crate::scheduler::replicas::routes())
        .merge(debug_routes())
        .merge(mesh_routes())
        // Operational region and secret-safe deployment-configuration reads.
        .merge(crate::meta::routes())
        // OAuth2 provider management API (spec 10). The browser-facing
        // `/oauth2/{authorize,tokens,revoke}` endpoints nest at the root in
        // [`base_router`].
        .merge(crate::oauth2::oauth2_api_router())
        // OAuth2 provider enable/registration switches. Deliberately a
        // separate tree: it stays mounted while the provider is disabled,
        // so an operator can always turn it on.
        .merge(crate::oauth2::oauth2_settings_router())
        // Per-user authorized-application listing and grant revocation
        // (`/oauth2/grants*`), same envelope tree, subject-scoped.
        .merge(crate::oauth2::oauth2_grants_router())
        // External applications surface: registration, links, and the
        // launch-proxy routes the signed-in browser hits.
        .merge(crate::apps::routes())
        // Agent-reported app health (`/agent/app-status`, spec 07 route
        // family, app-domain handler): merged next to the agents lane's
        // `/agent` nest, carrying its own agent-service extension.
        .merge(crate::apps::agent_routes(state))
        // Agent-reported TCP listening-port snapshot for the Ports surface
        // (`/agent/listening-ports`), same agent-service extension.
        .merge(crate::portforward::agent_routes(state))
        // Agent firewall policy pull and decision reporting
        // (`/agent/firewall/{rules,logs}`), same agent-service extension.
        .merge(crate::firewall::agent_routes(state))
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
    api.layer(AddExtensionLayer::new(identities))
        .layer(AddExtensionLayer::new(auth))
        .layer(AddExtensionLayer::new(webpush))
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

/// Operator debug surface: the deployment health mute settings
/// (`GET`/`PUT /debug/health/settings`) and the runtime profile collector
/// (`GET /debug/profile`, `GET /debug/profile/{profile}`), authenticated
/// and deployment-RBAC gated inside the handlers. `OpenAPI` ships as the
/// generated `openapi.json` snapshot (xtask), and the ops health and
/// metrics listeners serve their own ports (spec 17 section 2.6), not this
/// router — the profiler deliberately has no ops-listener twin, so no
/// unauthenticated deployment can ever collect a profile. Target-user OIDC
/// claim inspection is mounted at `/debug/users/{user}/oidc-claims` by
/// `users_routes()` so it remains available without an OIDC provider and uses
/// the same deployment-read boundary. The live mesh-coordinator JSON read is
/// mounted at `/debug/coordinator` by the focused debug coordinator module.
pub fn debug_routes() -> Router<AppState> {
    crate::health::debug_routes()
        .merge(crate::debug::profile::routes())
        .merge(crate::debug::coordinator::routes())
}

/// Mesh coordination, relay-token, and relay WebSocket routes (specs 08/22).
pub fn mesh_routes() -> Router<AppState> {
    crate::mesh::mesh_routes()
}

/// Additive build-info response. The original typed build identity is
/// flattened so existing JSON consumers keep their fields, while the closed
/// experiment snapshot is explicit and contains no configuration credentials.
#[derive(Debug, Serialize)]
struct BuildInfoResponse {
    #[serde(flatten)]
    build: libredev_types::LocalBuildInfo,
    experiments: libredev_config::ExperimentsConfig,
}

fn buildinfo_response(state: &AppState) -> BuildInfoResponse {
    let build = libredev_common::buildinfo::BuildInfo::current();
    // Reachability answer for clients: the configured access URL when the
    // operator set one, the listening address in its place otherwise.
    let external_url = state.config.access_url.as_ref().map_or_else(
        || format!("http://{}", state.config.http_address),
        ToString::to_string,
    );
    BuildInfoResponse {
        build: libredev_types::LocalBuildInfo {
            version: build.version,
            commit: build.commit,
            build_time: build.build_time,
            dirty: build.dirty,
            target_os: build.target_os,
            target_arch: build.target_arch,
            agent_api_version: build.agent_api_version,
            provisioner_api_version: build.provisioner_api_version,
            external_url,
        },
        // Read the serving snapshot on every request. A rebuilt/reloaded
        // AppState therefore cannot leave a stale effective-state projection.
        experiments: state.config.experiments,
    }
}

/// `GET /api/v1/buildinfo`: local build identity from the canonical
/// `libredev_common::buildinfo::BuildInfo`, enriched with the runtime
/// access URL and effective static experiments, with zero outbound calls
/// (spec 17 section 2.8).
async fn buildinfo(
    State(state): State<AppState>,
    RequestIdExt(_request_id): RequestIdExt,
) -> axum::Json<BuildInfoResponse> {
    axum::Json(buildinfo_response(&state))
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
