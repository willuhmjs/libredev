//! The wildcard-domain proxy hop: recognize app traffic, authorize it,
//! mint the grant cookie, and pump bytes to the agent through the mesh
//! dial seam (spec 09 "Request flow", spec 22 section 3.7).
//!
//! [`proxy_guard`] mounts outermost in `base_router`: app traffic bypasses
//! the dashboard's CSP/security-header/CSRF chain (the app origin is not
//! the dashboard's document) while still sharing the deployment-wide
//! per-caller rate budget. Requests that classify as app traffic answer
//! entirely from this module; everything else falls through untouched.
//!
//! Request flow per spec 09 (mirrors [`crate::apps::handlers::host_token`]
//! verdicts; both paths re-evaluate sharing server-side before anything
//! is signed):
//!
//! 1. Classify the request ([`crate::apps::listener::classify`]).
//! 2. Identify the viewer: a `?libredev_token=` sign-in exchange (the
//!    authorization hop's query-mode return leg), a valid grant cookie
//!    bound to the exact identity, or - for path-form requests only, where
//!    the request is same-origin with the dashboard - the session cookie.
//! 3. Authorize the open. Sharing levels (app shares, port-share levels)
//!    only decide visibility and entry: anonymous callers who could gain
//!    access by signing in are redirected through the API-origin hop
//!    (`/api/v1/apps/auth-redirect?mode=query`), and identified callers
//!    who fail a share get an honest 403/404 page. Deliberate sharing
//!    restriction (the documented resolution of spec 09's share levels
//!    against spec 37's scoped dial grants): no share level — public
//!    included — authorizes a mesh dial by itself.
//! 4. Exchange leg: mint the grant, answer 307 to the clean URL with the
//!    `Set-Cookie`. Every subsequent proxied request re-mints the grant
//!    and refreshes the cookie (coder's per-request refresh), so a page
//!    load never races the 60-second expiry.
//! 5. Resolve the active subject and dial [`crate::apps::AppDialBackend`]
//!    with `app.v1:{host}:{port}` only after workspace `connect` and liveness
//!    produce a scoped grant. Anonymous/share-only access without `connect`
//!    is refused. The pump is a hand-rolled HTTP/1.1 forward (the server crate deliberately
//!    has no hyper client), framing rewritten per direction, WebSocket
//!    upgrades bridged end-to-end. The proxied session is logged to
//!    `workspace_app_stats` (start at dial, end at body completion) and
//!    traced on connect/disconnect.

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use axum::body::Body;
use axum::extract::ws::{Message as BrowserMessage, WebSocket, WebSocketUpgrade};
use axum::extract::{ConnectInfo, FromRequestParts, Request, State};
use axum::http::header::{HeaderMap, HeaderName, HeaderValue, SET_COOKIE};
use axum::http::request::Parts;
use axum::http::{Method, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use bytes::Bytes;
use futures_util::StreamExt;
use libredev_mesh::dial::{DialError, DialErrorKind, DialRejectCode, MeshStream};
use libredev_types::apps::AppSharingLevel;
use sqlx::PgPool;
use tokio::io::{
    AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader, ReadHalf, WriteHalf,
};
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use uuid::Uuid;

use super::handlers::issuer;
use super::listener::{
    self, AppRoute, Classification, app_grant_cookie, classify, exchange_token,
    strip_exchange_param,
};
use super::proxy::{AGENT_MIN_LISTENING_PORT, APP_GRANT_COOKIE, app_url_port, dial_service_name};
use super::store;
use super::subdomain::AppTarget;
use super::tokens;
use crate::AppState;
use crate::authn::middleware::require_session;
use crate::authn::store::{Role, UserStatus};
use crate::authorization::model::{Action, Resource, resources};
use crate::authorization::resolve::Authz;
use crate::middleware::proxy_trust::ProxyTrust;

/// Upper bound on response-head bytes, including discarded interim heads;
/// each status, header, chunk-size, and trailer line has its own line limit.
const MAX_HEAD_BYTES: usize = 64 * 1024;
const MAX_LINE_BYTES: usize = 8 * 1024;
/// Response body pump granularity and downstream channel depth.
const PUMP_CHUNK_BYTES: usize = 64 * 1024;

/// The dialed stream split for the request/response pump.
type UpstreamReader = BufReader<ReadHalf<MeshStream>>;
type UpstreamWriter = WriteHalf<MeshStream>;

/// The outermost app-proxy layer (see the module docs). Mounted by
/// `base_router`; requests that are not app traffic are passed through
/// untouched.
pub async fn proxy_guard(State(state): State<AppState>, request: Request, next: Next) -> Response {
    let wildcard = state
        .config
        .wildcard_domain
        .as_deref()
        .map(|zone| zone.trim_start_matches("*.").to_owned());
    if wildcard.is_none() && !state.options.path_apps_enable {
        return next.run(request).await;
    }
    let Some(host_header) = request
        .headers()
        .get(axum::http::header::HOST)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned)
    else {
        return next.run(request).await;
    };
    let host = host_header.split(':').next().unwrap_or_default().to_owned();
    let path = request.uri().path().to_owned();
    let access_host = state
        .config
        .access_url
        .as_ref()
        .and_then(|url| url.host_str())
        .map(str::to_owned);
    match classify(
        &host,
        &path,
        wildcard.as_deref(),
        state.options.path_apps_enable,
        access_host.as_deref(),
    ) {
        Classification::Pass => next.run(request).await,
        Classification::Invalid { status, reason } => {
            tracing::debug!(%reason, "app proxy rejected request");
            error_page(status, "Invalid app request", &reason)
        }
        Classification::App {
            route,
            forward_path,
            identity,
        } => serve_app(state, request, route, forward_path, identity, host_header).await,
    }
}

/// Everything needed to record one proxied session (stats row plus the
/// connect/disconnect log pair).
struct Session {
    id: Uuid,
    db: PgPool,
    method: &'static str,
    label: String,
    workspace_id: Uuid,
    agent_id: Uuid,
    user_id: Option<Uuid>,
}

impl Session {
    fn who(&self) -> String {
        self.user_id
            .map_or_else(|| "anonymous".to_owned(), |u| u.to_string())
    }

    /// Record the session start. Failure is logged, never fatal: the
    /// proxy must keep serving when the stats write fails.
    async fn start(&self) {
        if let Err(error) = store::start_app_session(
            &self.db,
            self.id,
            self.user_id,
            self.workspace_id,
            self.agent_id,
            self.method,
            &self.label,
        )
        .await
        {
            tracing::warn!(?error, session = %self.id, "app session start could not be recorded");
        }
        // Usage accounting: an authorized app session is live workspace
        // usage — it extends the autostop deadline and the dormancy clock
        // (reference: the upstream proxy's collector bumps last_used on
        // every authorized app request). The facts are the session's own
        // server-resolved ids — `workspace_id`/`agent_id` come from the
        // `authorize_open` resolution this very request passed, and
        // `user_id` from the verified viewer — and `start()` runs only
        // after the dial authorizer accepted the connection. Nothing
        // client-supplied reaches `ActivityFacts`, so a request can never
        // steer a bump into another workspace. Best-effort by contract: a
        // degraded usage path never fails an already-authorized session.
        crate::workspaces::usage::bump_best_effort(
            Some(&self.db),
            crate::workspaces::usage::ActivityFacts {
                workspace_id: self.workspace_id,
                agent_id: Some(self.agent_id),
                user_id: self.user_id,
            },
            crate::workspaces::usage::ActivitySource::AppSession,
        )
        .await;
    }

    /// Record the session end and emit the disconnect log line.
    async fn end(&self, outcome: &str) {
        if let Err(error) = store::end_app_session(&self.db, self.id).await {
            tracing::warn!(?error, session = %self.id, "app session end could not be recorded");
        }
        tracing::info!(
            session = %self.id,
            app = %self.label,
            access = self.method,
            user = self.who(),
            workspace = %self.workspace_id,
            agent = %self.agent_id,
            %outcome,
            "app session ended"
        );
    }

    /// Refresh this open row's liveness and fold in the requests/messages
    /// relayed since the previous beat. Best-effort like start/end; closed
    /// rows ignore it (frozen history).
    async fn heartbeat(&self, requests_delta: u32) {
        if let Err(error) = store::heartbeat_app_session(
            &self.db,
            self.id,
            i32::try_from(requests_delta).unwrap_or(i32::MAX),
        )
        .await
        {
            tracing::warn!(?error, session = %self.id, "app session heartbeat could not be recorded");
        }
    }

    /// Detached clone for moving session facts into upgrade callbacks.
    fn duplicated(&self) -> Session {
        Session {
            id: self.id,
            db: self.db.clone(),
            method: self.method,
            label: self.label.clone(),
            workspace_id: self.workspace_id,
            agent_id: self.agent_id,
            user_id: self.user_id,
        }
    }
}

/// How often a live proxied connection refreshes its stats row. Comfortably
/// inside [`store::APP_SESSION_STALE_AFTER_SECONDS`] so the sweep only ever
/// sees rows whose serving proxy actually died (reference behaviour: the
/// upstream app-stats collector refreshes in-use session rows on its report
/// interval).
const APP_SESSION_HEARTBEAT: Duration = Duration::from_secs(30);

/// Per-direction liveness meter for one open stats row: accumulates relayed
/// ingress messages and flushes them at most once per heartbeat interval.
/// Long-lived connections (streams, WebSocket bridges) therefore keep their
/// row fresh while the proxy lives, and stop dead with it when it crashes.
struct SessionLiveness {
    pending: u32,
    next_flush: tokio::time::Instant,
}

impl SessionLiveness {
    fn new() -> Self {
        Self {
            pending: 0,
            next_flush: tokio::time::Instant::now() + APP_SESSION_HEARTBEAT,
        }
    }

    /// Count one relayed request/message on this direction.
    fn note_message(&mut self) {
        self.pending = self.pending.saturating_add(1);
    }

    /// Flush accumulated counts if the interval elapsed (zero counts still
    /// beat, keeping pure-egress sessions visibly alive).
    async fn flush_due(&mut self, session: &Session) {
        if tokio::time::Instant::now() < self.next_flush {
            return;
        }
        self.next_flush = tokio::time::Instant::now() + APP_SESSION_HEARTBEAT;
        session.heartbeat(std::mem::take(&mut self.pending)).await;
    }

    /// Final flush at connection close (the row's `end` follows).
    async fn finish(&mut self, session: &Session) {
        let pending = std::mem::take(&mut self.pending);
        if pending > 0 {
            session.heartbeat(pending).await;
        }
    }
}

/// Where the proxy stopped.
enum Deny {
    /// Not authorized now, but a sign-in might change the answer.
    Hop,
    /// The identity does not satisfy the target (or path-owner forcing).
    Forbidden,
    /// The target resolved and its share admits the viewer, but the mesh
    /// dial requires an active workspace `connect` that the viewer lacks
    /// (deliberate sharing restriction, see the module docs).
    NeedConnect,
    /// No such app / share / row.
    NotFound,
    /// Everything resolved but the agent is not connected.
    Offline,
    /// The app row exposes no dialable port (server-side misconfiguration).
    Misconfigured,
}

/// The dialed coordinates after a successful authorization.
struct DialPlan {
    agent_id: Uuid,
    port: u16,
    session: Session,
}

async fn serve_app(
    state: AppState,
    request: Request,
    route: AppRoute,
    forward_path: String,
    identity: String,
    host_header: String,
) -> Response {
    let db = match store::pool(&state) {
        Ok(db) => db,
        Err(error) => return error.into_response(),
    };
    let (mut parts, body) = request.into_parts();
    let client_ip = client_ip(&state, &parts);

    // Shared per-caller budget (spec 17 section 1.9): app traffic draws
    // from the same window as the API because the guard uses the same
    // limiter instance as the middleware chain.
    if let Err(retry_after) = state.rate_limiter.check(&client_ip.to_string()) {
        let mut response = error_page(
            StatusCode::TOO_MANY_REQUESTS.as_u16(),
            "Too many requests",
            "This caller has spent its request budget for this minute.",
        );
        if let Ok(value) = HeaderValue::from_str(&retry_after.as_secs().to_string()) {
            response
                .headers_mut()
                .insert(axum::http::header::RETRY_AFTER, value);
        }
        return response;
    }

    // Reserved ports are rejected before resolution so a hand-built host
    // label cannot aim the proxy at service ports (coder's
    // `AgentMinimumListeningPort` guard).
    if let AppRoute::Subdomain(parsed) = &route
        && let Some(port) = parsed.target.port()
        && port < AGENT_MIN_LISTENING_PORT
    {
        return error_page(
            StatusCode::BAD_REQUEST.as_u16(),
            "Reserved port",
            &format!("port {port} is below the minimum listening port this proxy will dial."),
        );
    }

    let query = parts.uri.query().map(str::to_owned);
    let signin = exchange_token(query.as_deref());
    let grant_cookie = cookie_value(&parts.headers, APP_GRANT_COOKIE);
    let now = chrono::Utc::now();

    // Identity resolution, in order of authority: the single-use sign-in
    // exchange, the grant cookie, then (path form only, safe methods only)
    // the same-origin dashboard session.
    let mut exchanged = false;
    let mut viewer = None;
    let mut granted = false;
    // The bearer/session credential behind the viewer, when one is
    // present: its resource allow-list caps the mesh dial alongside the
    // role decision (a cookie session carries none).
    let mut pat_scope: Option<crate::authorization::model::Scope> = None;
    if let Some(token) = &signin {
        match tokens::verify_app_signin_shared(
            token,
            &state.app_tokens.jwks(),
            Some(&issuer(&state)),
            None,
            Some(&identity),
            &db,
            now,
        )
        .await
        {
            Ok(claims) => {
                viewer = Some(claims.sub);
                exchanged = true;
            }
            Err(tokens::AppTokenError::LedgerUnavailable) => {
                return error_page(
                    StatusCode::SERVICE_UNAVAILABLE.as_u16(),
                    "Sign-in unavailable",
                    "The app sign-in replay ledger is unavailable. Retry shortly.",
                );
            }
            Err(error) => {
                tracing::debug!(%error, identity, "app sign-in token rejected");
                return error_page(
                    StatusCode::FORBIDDEN.as_u16(),
                    "Sign-in failed",
                    "The app sign-in token is invalid, expired, or already used. \
                     Re-open the app from the dashboard.",
                );
            }
        }
    }
    if !exchanged && let Some(token) = &grant_cookie {
        match tokens::verify_app_grant(
            token,
            &state.app_tokens.jwks(),
            Some(&issuer(&state)),
            None,
            Some(&identity),
            now,
        ) {
            Ok(claims) => {
                viewer = Some(claims.sub);
                granted = true;
            }
            Err(error) => {
                tracing::debug!(%error, identity, "app grant rejected, re-authorizing");
            }
        }
    }
    if viewer.is_none()
        && !granted
        && matches!(route, AppRoute::Path { .. })
        && matches!(parts.method.as_ref(), "GET" | "HEAD")
    {
        // Path-form requests arrive on the dashboard origin, so the
        // session cookie rides along; a failed session stays anonymous
        // (the hop will bounce to sign-in). A bearer token must carry
        // `connection:use` to identify the dial here (session tokens hold
        // `libredev:all`), and its resource allow-list becomes the dial's
        // ceiling.
        if let Ok(auth) = require_session(&state.auth, &parts).await
            && auth.require_scope("connection:use").is_ok()
        {
            viewer = Some(auth.user.id);
            pat_scope = auth.authorization_scope();
        }
    }

    let plan = match authorize_open(&state, &db, &route, viewer, pat_scope.clone()).await {
        Ok(plan) => plan,
        Err(Deny::Hop) => return redirect_to_hop(&state, &identity, &parts),
        Err(Deny::Forbidden) => {
            return error_page(
                StatusCode::FORBIDDEN.as_u16(),
                "Access denied",
                "You do not have permission to open this workspace app.",
            );
        }
        Err(Deny::NeedConnect) => {
            return error_page(
                StatusCode::FORBIDDEN.as_u16(),
                "Access denied",
                "Workspace connect permission is required for mesh app dials.",
            );
        }
        Err(Deny::NotFound) => {
            return error_page(
                StatusCode::NOT_FOUND.as_u16(),
                "App not found",
                "No workspace app matches this address.",
            );
        }
        Err(Deny::Offline) => {
            return error_page(
                StatusCode::BAD_GATEWAY.as_u16(),
                "Workspace is offline",
                "The agent behind this app is not connected. Start the workspace and retry.",
            );
        }
        Err(Deny::Misconfigured) => {
            return error_page(
                StatusCode::BAD_GATEWAY.as_u16(),
                "App is not reachable",
                "The registered app URL does not expose a dialable port.",
            );
        }
    };

    // Every authenticated proxied request re-mints the grant and refreshes
    // the cookie (coder parity): a page load never races the expiry, and
    // a share change takes effect on the next open, not the next cookie.
    // The minted grant is also what the workload sees in its `Cookie`
    // header: the caller's own copy is stripped by the contract filter and
    // replaced with the freshly signed one.
    let secure = forwarded_proto(&state, &parts.headers, peer_trusted(&state, &parts)) == "https";
    let minted = viewer.map(|user| {
        state
            .app_tokens
            .mint_grant(&issuer(&state), user, &identity, now, tokens::APP_TOKEN_TTL)
            .map(|token| {
                (
                    format!("{APP_GRANT_COOKIE}={token}"),
                    app_grant_cookie(&token, &route, tokens::APP_TOKEN_TTL.num_seconds(), secure),
                )
            })
            .map_err(|error| {
                tracing::error!(%error, identity, "app grant could not be signed");
                error
            })
            .ok()
    });
    if exchanged {
        // The exchange leg never pumps bytes: answer 307 to the clean URL
        // (token leaves the address bar) carrying the cookie. A mint
        // failure here is a server fault, not a reason to bounce the
        // caller back into the hop loop.
        let Some((_, cookie)) = minted.flatten() else {
            return error_page(
                StatusCode::INTERNAL_SERVER_ERROR.as_u16(),
                "Proxy error",
                "the app grant could not be signed.",
            );
        };
        let clean = strip_exchange_param(&path_and_query(&parts));
        return axum::http::Response::builder()
            .status(StatusCode::TEMPORARY_REDIRECT)
            .header(axum::http::header::LOCATION, clean)
            .header(SET_COOKIE, cookie)
            .body(Body::empty())
            .map_or_else(
                |_| error_page(500, "Proxy error", "the redirect could not be constructed"),
                IntoResponse::into_response,
            );
    }
    let (forward_cookie, response_cookie) = minted.flatten().unzip();

    let upgrade = upgrade_kind(&parts.headers);
    if matches!(upgrade, Some(Upgrade::Other)) {
        return error_page(
            StatusCode::BAD_REQUEST.as_u16(),
            "Unsupported upgrade",
            "This proxy bridges WebSocket upgrades only.",
        );
    }
    // The offered subprotocol list must be read before the extractor
    // consumes the upgrade headers.
    let offered_protocols = websocket_protocols(&parts.headers);
    let browser = if upgrade.is_some() {
        match WebSocketUpgrade::from_request_parts(&mut parts, &state).await {
            Ok(ws) => Some(ws),
            Err(error) => return error.into_response(),
        }
    } else {
        None
    };

    let service = dial_service_name(&host_header, plan.port);
    let user = match plan.session.user_id {
        None => {
            return error_page(
                StatusCode::FORBIDDEN.as_u16(),
                "Access denied",
                "Workspace connect permission is required for mesh app dials.",
            );
        }
        Some(user_id) => match state.auth.store().find_user_by_id(user_id).await {
            Ok(Some(user)) if user.status == UserStatus::Active => user,
            Ok(_) => {
                return error_page(
                    StatusCode::FORBIDDEN.as_u16(),
                    "Access denied",
                    "The app grant subject is not an active user.",
                );
            }
            Err(error) => {
                tracing::warn!(%error, "app dial subject lookup failed");
                return error_page(
                    StatusCode::SERVICE_UNAVAILABLE.as_u16(),
                    "Proxy error",
                    "The app dial subject could not be verified.",
                );
            }
        },
    };
    let upstream = match state
        .app_dial
        .dial_upstream_for_user(
            &user,
            pat_scope,
            plan.session.workspace_id,
            plan.agent_id,
            &service,
        )
        .await
    {
        Ok(stream) => stream,
        Err(error) => {
            tracing::warn!(%error, service, "app dial failed");
            // An authorization refusal at mint/handshake time is an honest
            // 403, not a transport failure: something between the share
            // precheck and the grant said no (revoked RBAC, forged scope).
            let (status, headline) = match &error {
                DialError::Refused {
                    code: DialRejectCode::NotPermitted,
                    ..
                } => (403, "Access denied"),
                _ => match error.kind() {
                    DialErrorKind::Timeout => (504, "Workspace did not answer"),
                    _ => (502, "Workspace is unreachable"),
                },
            };
            return error_page(
                status,
                headline,
                &format!("the agent refused or failed the connection ({error})."),
            );
        }
    };

    plan.session.start().await;
    tracing::info!(
        session = %plan.session.id,
        app = %plan.session.label,
        access = plan.session.method,
        user = plan.session.who(),
        port = plan.port,
        %identity,
        "app session connected"
    );

    let target = proxy_target(&forward_path, query);
    if let Some(browser) = browser {
        return relay_websocket(
            &state,
            browser,
            upstream,
            &host_header,
            &target,
            parts.headers,
            &offered_protocols,
            client_ip,
            secure,
            plan.session,
            forward_cookie,
            response_cookie,
        )
        .await;
    }

    pump_http(
        upstream,
        parts.method,
        &target,
        parts.headers,
        body,
        &client_ip.to_string(),
        &host_header,
        if secure { "https" } else { "http" },
        forward_cookie,
        response_cookie,
        plan.session,
    )
    .await
}

/// Decide whether the viewer may open the target and where to dial. The
/// verdict mirrors [`crate::apps::handlers::host_token`] (the broker
/// endpoint mints grants on exactly these rules); the proxy re-checks on
/// every request because sharing can change between page loads.
/// `pat_scope` is the request credential's resource allow-list ceiling.
async fn authorize_open(
    state: &AppState,
    db: &PgPool,
    route: &AppRoute,
    viewer: Option<Uuid>,
    pat_scope: Option<crate::authorization::model::Scope>,
) -> Result<DialPlan, Deny> {
    let plan = |agent_id: Uuid,
                port: u16,
                workspace_id: Uuid,
                method: &'static str,
                label: String,
                live: bool|
     -> Result<DialPlan, Deny> {
        if !live {
            return Err(Deny::Offline);
        }
        Ok(DialPlan {
            agent_id,
            port,
            session: Session {
                id: Uuid::new_v4(),
                db: db.clone(),
                method,
                label,
                workspace_id,
                agent_id,
                user_id: viewer,
            },
        })
    };
    match route {
        AppRoute::Subdomain(parsed) => match &parsed.target {
            AppTarget::SubdomainApp { slug } => {
                let resolved = store::resolve_by_slug(
                    db,
                    &parsed.owner,
                    &parsed.workspace,
                    None,
                    slug,
                    viewer,
                )
                .await
                .map_err(|_| Deny::NotFound)?
                .ok_or(Deny::NotFound)?;
                let row = &resolved.app;
                if !row.cap_allows() {
                    return Err(Deny::Forbidden);
                }
                if !resolved.can_read {
                    // Coder hides owner-level apps from outsiders
                    // entirely (404, not 403) so the level is not probeable.
                    return Err(if viewer.is_none() {
                        Deny::Hop
                    } else if row.sharing_level == "owner" {
                        Deny::NotFound
                    } else {
                        Deny::Forbidden
                    });
                }
                let port = app_url_port(&row.url).ok_or(Deny::Misconfigured)?;
                // Deliberate sharing restriction (resolves spec 09's
                // share-level model against spec 37's scoped dial grants):
                // every mesh dial binds an active end-user subject with
                // workspace `connect`. Share levels still gate visibility
                // and entry above, but a share alone never dials: anonymous
                // viewers hop to sign-in, identified viewers without
                // `connect` get an honest 403. There is no allow-all path.
                let user = viewer.ok_or(Deny::Hop)?;
                if !connect_allowed(
                    state,
                    user,
                    row.workspace_id,
                    row.owner_id,
                    row.organization_id,
                    pat_scope.as_ref(),
                )
                .await
                {
                    return Err(Deny::NeedConnect);
                }
                plan(
                    row.agent_id,
                    port,
                    row.workspace_id,
                    "subdomain",
                    row.slug.clone(),
                    row.agent_live,
                )
            }
            AppTarget::Port { port, agent_name } => {
                let share = store::resolve_port_share(
                    db,
                    &parsed.owner,
                    &parsed.workspace,
                    agent_name,
                    i32::from(*port),
                )
                .await
                .map_err(|_| Deny::NotFound)?
                .ok_or(Deny::NotFound)?;
                if !share.cap_allows() {
                    return Err(Deny::Forbidden);
                }
                match share.share_level.as_str() {
                    "public" => {}
                    "authenticated" if viewer.is_some() => {}
                    "organization" => {
                        let user = viewer.ok_or(Deny::Hop)?;
                        if user != share.owner_id
                            && !store::is_org_member(db, share.organization_id, user)
                                .await
                                .map_err(|_| Deny::NotFound)?
                        {
                            return Err(Deny::Forbidden);
                        }
                    }
                    // `owner` (and any future level) first demands an
                    // identified viewer; the uniform dial gate below decides.
                    _ => {
                        viewer.ok_or(Deny::Hop)?;
                    }
                }
                // Uniform dial gate (mirrors the subdomain branch): every
                // subject, including the workspace owner, needs `connect`.
                // The share row alone never authorizes a mesh dial (spec 37
                // scoped grants).
                let user = viewer.ok_or(Deny::Hop)?;
                if !connect_allowed(
                    state,
                    user,
                    share.workspace_id,
                    share.owner_id,
                    share.organization_id,
                    pat_scope.as_ref(),
                )
                .await
                {
                    return Err(Deny::NeedConnect);
                }
                plan(
                    share.agent_id,
                    *port,
                    share.workspace_id,
                    "port",
                    port.to_string(),
                    share.agent_live,
                )
            }
        },
        AppRoute::Path {
            owner,
            workspace,
            agent,
            slug,
        } => {
            // Path access is forced to the owner level (spec 09 "Access
            // control"): the viewer must BE the workspace owner, and that
            // owner must hold `connect` like any owner-level open.
            let user = viewer.ok_or(Deny::Hop)?;
            let resolved =
                store::resolve_by_slug(db, owner, workspace, agent.as_deref(), slug, Some(user))
                    .await
                    .map_err(|_| Deny::NotFound)?
                    .ok_or(Deny::NotFound)?;
            let row = &resolved.app;
            if row.owner_id != user {
                return Err(Deny::Forbidden);
            }
            // Path routes are owner-forced, so their effective level is owner
            // even when the subdomain row names a wider audience. Unknown caps
            // still fail closed; every known cap admits owner-level access.
            if !row.cap_allows_level(AppSharingLevel::Owner) {
                return Err(Deny::Forbidden);
            }
            if !connect_allowed(
                state,
                user,
                row.workspace_id,
                row.owner_id,
                row.organization_id,
                pat_scope.as_ref(),
            )
            .await
            {
                return Err(Deny::NeedConnect);
            }
            let port = app_url_port(&row.url).ok_or(Deny::Misconfigured)?;
            plan(
                row.agent_id,
                port,
                row.workspace_id,
                "path",
                row.slug.clone(),
                row.agent_live,
            )
        }
    }
}

/// The RBAC `connect` decision for every mesh dial (all sharing levels).
/// Deployment owners use the same site-owner wildcard as the scoped dial
/// minter; other callers need an explicit workspace grant. The request
/// credential's resource allow-list (`pat_scope`, when present) is a
/// ceiling over every path, owner floors included.
async fn connect_allowed(
    state: &AppState,
    user: Uuid,
    workspace_id: Uuid,
    owner_id: Uuid,
    organization_id: Uuid,
    pat_scope: Option<&crate::authorization::model::Scope>,
) -> bool {
    if let Some(pat_scope) = pat_scope {
        if !pat_scope.permits(resources::WORKSPACE, Action::Connect, Some(workspace_id)) {
            return false;
        }
    }
    // The scoped dial minter applies the same site-owner wildcard. Resolve the
    // role here as well so an administrator is not rejected before that mint.
    let deployment_owner = match state.auth.store().find_user_by_id(user).await {
        Ok(Some(record)) => record.role == Role::Owner,
        _ => false,
    };
    let resource = Resource::new(resources::WORKSPACE)
        .with_id(workspace_id)
        .with_owner(owner_id)
        .in_org(organization_id);
    Authz::from_state(state)
        .check_user(user, deployment_owner, Action::Connect, &resource)
        .await
        .is_ok_and(|decision| decision.is_allow())
}

/// 302 to the API-origin authorization hop with `mode=query`: the session
/// cookie exists on the API origin (never on app wildcards, whose cookies
/// are host-only), the hop mints a single-use sign-in token bound to this
/// identity, and the return leg is exchanged here.
fn redirect_to_hop(state: &AppState, identity: &str, parts: &Parts) -> Response {
    let proto = forwarded_proto(state, &parts.headers, peer_trusted(state, parts));
    let authority = parts
        .headers
        .get(axum::http::header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("localhost");
    let return_to = format!("{proto}://{authority}{}", path_and_query(parts));
    let origin = state.config.access_url.as_ref().map_or_else(
        || format!("http://{}", state.config.http_address),
        |url| url.as_str().trim_end_matches('/').to_owned(),
    );
    let host_q: String = url::form_urlencoded::byte_serialize(identity.as_bytes()).collect();
    let redirect_q: String = url::form_urlencoded::byte_serialize(return_to.as_bytes()).collect();
    let location = format!(
        "{origin}/api/v1/apps/auth-redirect?host={host_q}&redirect_uri={redirect_q}&mode=query"
    );
    axum::http::Response::builder()
        .status(StatusCode::FOUND)
        .header(axum::http::header::LOCATION, location)
        .body(Body::empty())
        .map_or_else(
            |_| {
                error_page(
                    500,
                    "Proxy error",
                    "the authorization hop could not be constructed",
                )
            },
            IntoResponse::into_response,
        )
}

/// Kind of connection upgrade requested, if any.
enum Upgrade {
    WebSocket,
    Other,
}

fn upgrade_kind(headers: &HeaderMap) -> Option<Upgrade> {
    let connection_upgrade = headers
        .get_all(axum::http::header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .any(|token| token.trim().eq_ignore_ascii_case("upgrade"));
    if !connection_upgrade {
        return None;
    }
    let upgrade = headers.get(axum::http::header::UPGRADE)?.to_str().ok()?;
    let websocket = upgrade
        .split(',')
        .any(|token| token.trim().eq_ignore_ascii_case("websocket"));
    Some(if websocket {
        Upgrade::WebSocket
    } else {
        Upgrade::Other
    })
}

/// The subprotocols the client offered (before the extractor removes the
/// header), in the client's preference order.
fn websocket_protocols(headers: &HeaderMap) -> Vec<String> {
    headers
        .get_all("sec-websocket-protocol")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .map(str::to_owned)
        .collect()
}

/// The absolute path+query this proxy will request upstream.
fn proxy_target(forward_path: &str, query: Option<String>) -> String {
    match query {
        Some(query) if !query.is_empty() => format!("{forward_path}?{query}"),
        _ => forward_path.to_owned(),
    }
}

fn path_and_query(parts: &Parts) -> String {
    parts
        .uri
        .path_and_query()
        .map_or_else(|| parts.uri.path().to_owned(), ToString::to_string)
}

/// The caller's address, resolved by the same [`ProxyTrust`] value and
/// resolver as the `real_ip` middleware (which runs inside this guard, so the
/// extension is not populated yet).
fn client_ip(state: &AppState, parts: &Parts) -> IpAddr {
    ProxyTrust::from_config(state.config.as_ref()).resolve(&parts.headers, socket_peer(parts))
}

fn socket_peer(parts: &Parts) -> IpAddr {
    parts
        .extensions
        .get::<ConnectInfo<SocketAddr>>()
        .map_or(IpAddr::from([0, 0, 0, 0]), |ConnectInfo(addr)| addr.ip())
}

/// Whether the direct TCP peer is one of our own proxies. Forwarding
/// headers (`Forwarded`, `X-Forwarded-For`, `X-Forwarded-Proto`) may only
/// be believed when this is true.
fn peer_trusted(state: &AppState, parts: &Parts) -> bool {
    ProxyTrust::from_config(state.config.as_ref()).is_trusted(socket_peer(parts))
}

/// The scheme the workload should believe: an `X-Forwarded-Proto` wins only
/// when `peer_trusted` says the direct peer is one of our proxies (an
/// untrusted client must not be able to mint secure-cookie state through a
/// spoofed header), else this listener's own TLS state.
fn forwarded_proto(state: &AppState, headers: &HeaderMap, peer_trusted: bool) -> &'static str {
    if peer_trusted {
        let inbound = headers
            .get("x-forwarded-proto")
            .and_then(|v| v.to_str().ok())
            .map(str::to_ascii_lowercase);
        match inbound.as_deref() {
            Some("https") => return "https",
            Some("http") => return "http",
            _ => {}
        }
    }
    if state.config.tls.is_some() {
        "https"
    } else {
        "http"
    }
}

/// Extract one cookie value from the request's `Cookie` headers.
fn cookie_value(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get_all(axum::http::header::COOKIE)
        .iter()
        .find_map(|value| {
            let Ok(text) = value.to_str() else {
                return None;
            };
            text.split(';').find_map(|entry| {
                let entry = entry.trim();
                entry
                    .strip_prefix(name)
                    .filter(|rest| rest.starts_with('='))
                    .map(|rest| rest[1..].to_owned())
            })
        })
}

/// The framing an upstream response body uses (decided from its headers).
enum Framing {
    Empty,
    Length(u64),
    Chunked,
    UntilEof,
}

/// Forward one request over the dialed stream and stream the response
/// back. The request head is written first; the body pumps concurrently
/// (`Content-Length` preserved, chunked re-framed, `Connection: close` so
/// response framing is self-terminating). Response framing is decoded and
/// replayed downstream through a channel-backed body.
#[allow(clippy::too_many_arguments, clippy::type_complexity)]
async fn pump_http(
    upstream: MeshStream,
    method: Method,
    target: &str,
    mut headers: HeaderMap,
    body: Body,
    client_ip: &str,
    host: &str,
    proto: &str,
    forward_cookie: Option<String>,
    response_cookie: Option<String>,
    session: Session,
) -> Response {
    // Inbound framing decides the outbound framing (the contract filter
    // removes `Transfer-Encoding` from what it forwards).
    let request_chunked = headers
        .get_all(axum::http::header::TRANSFER_ENCODING)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .any(|v| v.to_ascii_lowercase().contains("chunked"));
    listener::strip_request_headers(&mut headers, client_ip, host, proto);
    if let Some(pair) = forward_cookie {
        let combined = match headers
            .remove(axum::http::header::COOKIE)
            .and_then(|value| value.to_str().ok().map(str::to_owned))
        {
            Some(existing) if !existing.is_empty() => format!("{existing}; {pair}"),
            _ => pair,
        };
        if let Ok(value) = HeaderValue::from_str(&combined) {
            headers.insert(axum::http::header::COOKIE, value);
        }
    }
    headers.append(
        axum::http::header::CONNECTION,
        HeaderValue::from_static("close"),
    );
    if request_chunked {
        headers.insert(
            axum::http::header::TRANSFER_ENCODING,
            HeaderValue::from_static("chunked"),
        );
    }

    let mut head = Vec::new();
    head.extend_from_slice(format!("{method} {target} HTTP/1.1\r\n").as_bytes());
    for (name, value) in &headers {
        head.extend_from_slice(name.as_str().as_bytes());
        head.extend_from_slice(b": ");
        head.extend_from_slice(value.as_bytes());
        head.extend_from_slice(b"\r\n");
    }
    head.extend_from_slice(b"\r\n");

    let (read_half, mut write_half) = tokio::io::split(upstream);
    let mut reader: UpstreamReader = BufReader::with_capacity(MAX_LINE_BYTES + 1, read_half);

    // Request pump: head, then body bytes (re-chunked when the inbound
    // request was chunked). hyper never yields body bytes without framing,
    // so a raw pump is exact for `Content-Length` and a no-op otherwise.
    let body_task = tokio::spawn(async move {
        if write_half.write_all(&head).await.is_err() {
            return;
        }
        let mut body = body.into_data_stream();
        while let Some(chunk) = body.next().await {
            let Ok(chunk) = chunk else { return };
            if chunk.is_empty() {
                continue;
            }
            let written = if request_chunked {
                write_chunk(&mut write_half, &chunk).await
            } else {
                write_half.write_all(&chunk).await
            };
            if written.is_err() {
                return;
            }
        }
        if request_chunked {
            let _ = write_half.write_all(b"0\r\n\r\n").await;
        }
        let _ = write_half.flush().await;
    });

    // Response head (1xx interim responses are skipped per RFC 9110).
    let head = match read_response_head(&mut reader).await {
        Ok(Some(head)) => head,
        Ok(None) => {
            body_task.abort();
            return error_page(
                StatusCode::BAD_GATEWAY.as_u16(),
                "Workspace returned no response",
                "the upstream closed the connection before answering.",
            );
        }
        Err(error) => {
            body_task.abort();
            return error_page(
                StatusCode::BAD_GATEWAY.as_u16(),
                "Workspace returned an invalid response",
                &error,
            );
        }
    };

    let mut response_headers = HeaderMap::new();
    for (name, value) in head.headers {
        let (Ok(name), Ok(value)) = (
            HeaderName::from_bytes(&name),
            HeaderValue::from_bytes(&value),
        ) else {
            tracing::debug!("dropping unparsable upstream header");
            continue;
        };
        response_headers.append(name, value);
    }
    // Framing is decided BEFORE the contract filter runs: `transfer-encoding`
    // is hop-by-hop and gets stripped from what the browser sees, but if the
    // decision runs after the strip the pump misclassifies a chunked upstream
    // as until-EOF, copies its framing raw, and hyper re-frames downstream -
    // double-framed bodies the browser cannot decode (observed as gzip
    // corruption and a request that never ends).
    let framing = decide_framing(head.status, &method, &response_headers);
    listener::strip_response_headers(&mut response_headers);
    if let Some(cookie) = response_cookie
        && let Ok(value) = HeaderValue::from_str(&cookie)
    {
        response_headers.append(SET_COOKIE, value);
    }
    // The proxy replays its own framing downstream. A known-length body
    // keeps its exact Content-Length (hyper then forwards raw bytes without
    // re-chunking); everything else is streamed and framed by hyper.
    response_headers.remove(axum::http::header::TRANSFER_ENCODING);
    match framing {
        Framing::Length(size) => {
            if let Ok(value) = HeaderValue::from_str(&size.to_string()) {
                response_headers.insert(axum::http::header::CONTENT_LENGTH, value);
            }
        }
        _ => {
            response_headers.remove(axum::http::header::CONTENT_LENGTH);
        }
    }

    let (tx, rx) = mpsc::channel::<Bytes>(16);
    tokio::spawn(async move {
        // Long-lived responses (streaming bodies, slow downloads) keep the
        // stats row alive while this pump runs; the sidecar dies with it,
        // so a crashed proxy's row goes stale and gets swept instead of
        // staying open forever.
        let beat_session = session.duplicated();
        let heartbeat = tokio::spawn(async move {
            loop {
                tokio::time::sleep(APP_SESSION_HEARTBEAT).await;
                beat_session.heartbeat(0).await;
            }
        });
        let outcome = pump_response_body(&mut reader, &tx, framing).await;
        heartbeat.abort();
        drop(tx);
        match &outcome {
            Ok(()) => session.end("ok").await,
            Err(reason) => {
                tracing::debug!(%reason, "app response body pump ended early");
                session.end(reason).await;
            }
        }
    });

    let mut parts = axum::http::Response::new(axum::body::Body::empty())
        .into_parts()
        .0;
    parts.status = head.status;
    parts.headers = response_headers;
    axum::http::Response::from_parts(
        parts,
        Body::from_stream(ReceiverStream::new(rx).map(Ok::<_, std::io::Error>)),
    )
    .into_response()
}

async fn write_chunk(writer: &mut UpstreamWriter, chunk: &[u8]) -> std::io::Result<()> {
    writer
        .write_all(format!("{:x}\r\n", chunk.len()).as_bytes())
        .await?;
    writer.write_all(chunk).await?;
    writer.write_all(b"\r\n").await
}

/// One parsed upstream response head.
struct ResponseHead {
    status: StatusCode,
    headers: Vec<(Vec<u8>, Vec<u8>)>,
}

/// Read status line + headers, skipping complete 1xx interim responses.
/// Returns `Ok(None)` on a clean EOF before any head byte.
async fn read_response_head<R>(reader: &mut R) -> Result<Option<ResponseHead>, String>
where
    R: AsyncBufRead + Unpin,
{
    let mut total = 0usize;
    loop {
        let mut head_line = String::new();
        let read = read_capped_line(reader, &mut head_line).await?;
        if read == 0 {
            return if total == 0 {
                Ok(None)
            } else {
                Err("the upstream closed mid-head".to_owned())
            };
        }
        total += head_line.len();
        if total > MAX_HEAD_BYTES {
            return Err("upstream response head exceeds the head budget".to_owned());
        }
        let line = head_line.trim_end_matches(['\r', '\n']);
        let mut pieces = line.splitn(3, ' ');
        let version = pieces.next().unwrap_or_default();
        if !version.starts_with("HTTP/1.") {
            return Err(format!(
                "upstream response line is not HTTP/1.x: {version:?}"
            ));
        }
        let code: u16 = pieces
            .next()
            .and_then(|code| code.parse().ok())
            .ok_or_else(|| "upstream status code is not numeric".to_owned())?;
        // 101 is a final protocol-switch response, not an interim response.
        let interim =
            (100..200).contains(&code) && code != StatusCode::SWITCHING_PROTOCOLS.as_u16();
        let status =
            StatusCode::from_u16(code).map_err(|_| format!("invalid status code {code}"))?;
        let mut headers = Vec::new();
        loop {
            let mut line = String::new();
            let read = read_capped_line(reader, &mut line).await?;
            if read == 0 {
                return Err("the upstream closed mid-head".to_owned());
            }
            total += line.len();
            if total > MAX_HEAD_BYTES {
                return Err("upstream response head exceeds the head budget".to_owned());
            }
            if line.trim().is_empty() {
                break;
            }
            let Some((name, value)) = line.split_once(':') else {
                return Err(format!(
                    "upstream header line is not `name: value`: {line:?}"
                ));
            };
            if !interim {
                headers.push((
                    name.trim().as_bytes().to_vec(),
                    value.trim().as_bytes().to_vec(),
                ));
            }
        }
        if !interim {
            return Ok(Some(ResponseHead { status, headers }));
        }
        // The complete interim head, including its blank line, has been
        // consumed. Discard its headers and parse the next status afresh.
    }
}

/// Read one line (terminator included) bounded by [`MAX_LINE_BYTES`];
/// returns bytes read (0 at clean EOF). Scanning is capped at one byte past
/// the limit so an unterminated line fails without waiting for EOF or growing
/// an unbounded buffer.
async fn read_capped_line<R>(reader: &mut R, buf: &mut String) -> Result<usize, String>
where
    R: AsyncBufRead + Unpin,
{
    buf.clear();
    let mut bytes = Vec::new();
    let mut read = 0usize;
    loop {
        let available = reader
            .fill_buf()
            .await
            .map_err(|error| format!("upstream head read failed: {error}"))?;
        if available.is_empty() {
            if read == 0 {
                return Ok(0);
            }
            break;
        }

        let remaining = MAX_LINE_BYTES + 1 - read;
        let scan_len = available.len().min(remaining);
        if let Some(newline) = available[..scan_len].iter().position(|byte| *byte == b'\n') {
            let used = newline + 1;
            if read + used > MAX_LINE_BYTES {
                return Err("upstream line exceeds the line budget".to_owned());
            }
            bytes.extend_from_slice(&available[..used]);
            reader.consume(used);
            read += used;
            break;
        }

        if scan_len == remaining {
            // The bounded prefix reached MAX_LINE_BYTES + 1 without a newline.
            // Consume only that prefix; the connection is abandoned on
            // this error, and any following bytes remain buffered.
            reader.consume(scan_len);
            return Err("upstream line exceeds the line budget".to_owned());
        }
        bytes.extend_from_slice(&available[..scan_len]);
        reader.consume(scan_len);
        read += scan_len;
    }
    *buf =
        String::from_utf8(bytes).map_err(|error| format!("upstream head read failed: {error}"))?;
    Ok(read)
}

fn decide_framing(status: StatusCode, method: &Method, headers: &HeaderMap) -> Framing {
    if method == Method::HEAD
        || status == StatusCode::NO_CONTENT
        || status == StatusCode::NOT_MODIFIED
    {
        return Framing::Empty;
    }
    let chunked = headers
        .get_all(axum::http::header::TRANSFER_ENCODING)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .any(|v| v.to_ascii_lowercase().contains("chunked"));
    if chunked {
        return Framing::Chunked;
    }
    match headers
        .get(axum::http::header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
    {
        Some(value) => value
            .trim()
            .parse::<u64>()
            .map_or(Framing::UntilEof, Framing::Length),
        None => Framing::UntilEof,
    }
}

/// Stream the upstream body into the downstream channel per `framing`.
/// `Ok(())` means the body completed (or the client hung up); `Err` ends
/// the stream early (the client sees a truncated body, which is honest).
async fn pump_response_body<R>(
    reader: &mut R,
    tx: &mpsc::Sender<Bytes>,
    framing: Framing,
) -> Result<(), &'static str>
where
    R: AsyncBufRead + Unpin,
{
    match framing {
        Framing::Empty => Ok(()),
        Framing::Length(mut remaining) => {
            let mut buf = vec![0u8; PUMP_CHUNK_BYTES];
            while remaining > 0 {
                let want = std::cmp::min(
                    usize::try_from(remaining).unwrap_or(usize::MAX),
                    PUMP_CHUNK_BYTES,
                );
                let read = reader
                    .read(&mut buf[..want])
                    .await
                    .map_err(|_| "upstream read failed mid-body")?;
                if read == 0 {
                    return Err("upstream closed before Content-Length was satisfied");
                }
                remaining -= read as u64;
                if tx.send(Bytes::copy_from_slice(&buf[..read])).await.is_err() {
                    return Ok(());
                }
            }
            Ok(())
        }
        Framing::Chunked => loop {
            let mut line = String::new();
            let read = read_capped_line(reader, &mut line)
                .await
                .map_err(|_| "chunk-size line read failed")?;
            if read == 0 {
                return Err("upstream closed mid-chunk framing");
            }
            let size = line
                .trim()
                .split(';')
                .next()
                .and_then(|hex| u64::from_str_radix(hex.trim(), 16).ok())
                .ok_or("chunk-size line is not valid hexadecimal")?;
            if size == 0 {
                // Trailer part (must end with a blank line).
                loop {
                    let mut trailer = String::new();
                    let read = read_capped_line(reader, &mut trailer)
                        .await
                        .map_err(|_| "trailer read failed")?;
                    if read == 0 || trailer.trim().is_empty() {
                        return Ok(());
                    }
                }
            }
            let mut remaining = size;
            let mut buf = vec![
                0u8;
                std::cmp::min(
                    usize::try_from(size).unwrap_or(usize::MAX),
                    PUMP_CHUNK_BYTES
                )
            ];
            while remaining > 0 {
                let want =
                    std::cmp::min(usize::try_from(remaining).unwrap_or(usize::MAX), buf.len());
                let read = reader
                    .read(&mut buf[..want])
                    .await
                    .map_err(|_| "chunk body read failed")?;
                if read == 0 {
                    return Err("upstream closed mid-chunk");
                }
                remaining -= read as u64;
                if tx.send(Bytes::copy_from_slice(&buf[..read])).await.is_err() {
                    return Ok(());
                }
            }
            // Consume the CRLF after each chunk's data.
            let mut crlf = [0u8; 2];
            reader
                .read_exact(&mut crlf)
                .await
                .map_err(|_| "chunk terminator read failed")?;
        },
        Framing::UntilEof => {
            let mut buf = vec![0u8; PUMP_CHUNK_BYTES];
            loop {
                let read = reader
                    .read(&mut buf)
                    .await
                    .map_err(|_| "upstream read failed mid-body")?;
                if read == 0 {
                    return Ok(());
                }
                if tx.send(Bytes::copy_from_slice(&buf[..read])).await.is_err() {
                    return Ok(());
                }
            }
        }
    }
}

/// A WebSocket upstream handshake request: the filtered client headers
/// plus the mandatory WebSocket handshake headers (tungstenite validates
/// their presence and writes them first, and errors on duplicates, so the
/// mandatory names are rebuilt here rather than forwarded).
struct UpstreamWsRequest {
    uri: String,
    headers: Vec<(String, String)>,
}

impl tokio_tungstenite::tungstenite::client::IntoClientRequest for UpstreamWsRequest {
    fn into_client_request(
        self,
    ) -> tokio_tungstenite::tungstenite::Result<
        tokio_tungstenite::tungstenite::handshake::client::Request,
    > {
        use tokio_tungstenite::tungstenite as ts;
        let Ok(mut request) = http::Request::get(self.uri.as_str()).body(()) else {
            return Err(ts::Error::Http(Box::new(http::Response::new(None))));
        };
        let skip: [HeaderName; 4] = [
            axum::http::header::CONNECTION,
            axum::http::header::UPGRADE,
            HeaderName::from_static("sec-websocket-key"),
            HeaderName::from_static("sec-websocket-version"),
        ];
        for (name, value) in &self.headers {
            if skip.iter().any(|m| m.as_str().eq_ignore_ascii_case(name)) {
                continue;
            }
            if let (Ok(name), Ok(value)) = (
                HeaderName::try_from(name.as_str()),
                HeaderValue::try_from(value.as_str()),
            ) {
                request.headers_mut().append(name, value);
            }
        }
        let headers = request.headers_mut();
        headers.insert(
            axum::http::header::CONNECTION,
            HeaderValue::from_static("Upgrade"),
        );
        headers.insert(
            axum::http::header::UPGRADE,
            HeaderValue::from_static("websocket"),
        );
        headers.insert(
            HeaderName::from_static("sec-websocket-version"),
            HeaderValue::from_static("13"),
        );
        headers.insert(
            HeaderName::from_static("sec-websocket-key"),
            HeaderValue::from_str(&ts::handshake::client::generate_key())
                .expect("generated key is a valid header value"),
        );
        Ok(request)
    }
}

fn response_header<'a>(head: &'a ResponseHead, name: &str) -> Option<&'a [u8]> {
    head.headers
        .iter()
        .find(|(candidate, _)| candidate.eq_ignore_ascii_case(name.as_bytes()))
        .map(|(_, value)| value.as_slice())
}

fn validate_upstream_handshake(
    head: &ResponseHead,
    key: &str,
    offered_protocols: &[String],
) -> Result<Option<String>, String> {
    if head.status != StatusCode::SWITCHING_PROTOCOLS {
        return Err(format!("upstream returned HTTP {}", head.status));
    }
    if !response_header(head, "upgrade")
        .is_some_and(|value| value.eq_ignore_ascii_case(b"websocket"))
    {
        return Err("upstream response has no valid Upgrade header".into());
    }
    if !response_header(head, "connection").is_some_and(|value| {
        value
            .split(|byte| *byte == b',')
            .any(|token| token.trim_ascii().eq_ignore_ascii_case(b"upgrade"))
    }) {
        return Err("upstream response has no valid Connection header".into());
    }
    let expected = tokio_tungstenite::tungstenite::handshake::derive_accept_key(key.as_bytes());
    if response_header(head, "sec-websocket-accept") != Some(expected.as_bytes()) {
        return Err("upstream response has an invalid Sec-WebSocket-Accept".into());
    }

    let selected = response_header(head, "sec-websocket-protocol")
        .map(|value| {
            std::str::from_utf8(value)
                .map(str::to_owned)
                .map_err(|_| "upstream subprotocol is not UTF-8".to_owned())
        })
        .transpose()?;
    if let Some(protocol) = selected.as_deref()
        && !offered_protocols.iter().any(|offered| offered == protocol)
    {
        return Err(format!(
            "upstream selected unoffered subprotocol {protocol:?}"
        ));
    }
    // No selection is valid even when the client offered protocols. Tungstenite's
    // client handshake rejects that case, so this proxy validates it explicitly.
    Ok(selected)
}

async fn upstream_websocket_handshake(
    request: UpstreamWsRequest,
    upstream: MeshStream,
    offered_protocols: &[String],
) -> Result<
    (
        tokio_tungstenite::WebSocketStream<MeshStream>,
        Option<String>,
    ),
    String,
> {
    use tokio_tungstenite::tungstenite::client::IntoClientRequest as _;

    let request = request
        .into_client_request()
        .map_err(|error| format!("cannot build upstream request: {error}"))?;
    let (head, key) = tokio_tungstenite::tungstenite::handshake::client::generate_request(request)
        .map_err(|error| format!("cannot encode upstream request: {error}"))?;
    let (read_half, mut write_half) = tokio::io::split(upstream);
    write_half
        .write_all(&head)
        .await
        .map_err(|error| format!("upstream handshake write failed: {error}"))?;
    write_half
        .flush()
        .await
        .map_err(|error| format!("upstream handshake flush failed: {error}"))?;

    let mut reader: UpstreamReader = BufReader::with_capacity(MAX_LINE_BYTES + 1, read_half);
    let response = read_response_head(&mut reader)
        .await?
        .ok_or_else(|| "upstream closed before its handshake response".to_owned())?;
    let selected = validate_upstream_handshake(&response, &key, offered_protocols)?;
    let tail = reader.buffer().to_vec();
    let upstream = reader.into_inner().unsplit(write_half);
    let socket = tokio_tungstenite::WebSocketStream::from_partially_read(
        upstream,
        tail,
        tokio_tungstenite::tungstenite::protocol::Role::Client,
        None,
    )
    .await;
    Ok((socket, selected))
}

/// Bridge a browser WebSocket to the upstream through the dialed mesh
/// stream. The upstream handshake happens before the 101 is answered, so
/// failures are honest 502s, not half-open upgrades.
#[allow(clippy::too_many_arguments)]
async fn relay_websocket(
    _state: &AppState,
    browser: WebSocketUpgrade,
    upstream: MeshStream,
    host: &str,
    target: &str,
    mut headers: HeaderMap,
    offered_protocols: &[String],
    client_ip: IpAddr,
    secure: bool,
    session: Session,
    forward_cookie: Option<String>,
    response_cookie: Option<String>,
) -> Response {
    listener::strip_request_headers(
        &mut headers,
        &client_ip.to_string(),
        host,
        if secure { "https" } else { "http" },
    );
    if let Some(pair) = forward_cookie {
        let combined = match headers
            .remove(axum::http::header::COOKIE)
            .and_then(|value| value.to_str().ok().map(str::to_owned))
        {
            Some(existing) if !existing.is_empty() => format!("{existing}; {pair}"),
            _ => pair,
        };
        if let Ok(value) = HeaderValue::from_str(&combined) {
            headers.insert(axum::http::header::COOKIE, value);
        }
    }
    // Rebuild the upgrade pair for the upstream handshake. Extensions are
    // not forwarded: this relay speaks the base framing only, and offering
    // an extension the upstream enables would corrupt the bridge.
    headers.insert(
        axum::http::header::UPGRADE,
        HeaderValue::from_static("websocket"),
    );
    headers.insert(
        axum::http::header::CONNECTION,
        HeaderValue::from_static("Upgrade"),
    );
    headers.remove("sec-websocket-extensions");
    if !offered_protocols.is_empty()
        && let Ok(value) = HeaderValue::from_str(&offered_protocols.join(", "))
    {
        headers.insert("sec-websocket-protocol", value);
    }
    let wire: Vec<(String, String)> = headers
        .iter()
        .filter_map(|(name, value)| {
            Some((name.as_str().to_owned(), value.to_str().ok()?.to_owned()))
        })
        .collect();
    let request = UpstreamWsRequest {
        uri: format!("{}://{host}{target}", if secure { "wss" } else { "ws" }),
        headers: wire,
    };
    let (upstream_ws, selected_protocol) =
        match upstream_websocket_handshake(request, upstream, offered_protocols).await {
            Ok(pair) => pair,
            Err(error) => {
                tracing::warn!(%error, "upstream WebSocket handshake failed");
                session.end("ws-handshake-failed").await;
                return error_page(
                    StatusCode::BAD_GATEWAY.as_u16(),
                    "Workspace refused the WebSocket handshake",
                    &format!("the upstream rejected the upgrade ({error})."),
                );
            }
        };
    // Relay the upstream's actual selection. In particular, an absent
    // selection is valid even when the browser offered subprotocols.
    let browser = match selected_protocol {
        Some(protocol) => browser.protocols([protocol]),
        None => browser,
    };

    let relay_session = session.duplicated();
    let mut response = browser.on_upgrade(move |socket| async move {
        bridge_sockets(socket, upstream_ws, relay_session).await;
    });
    if let Some(cookie) = response_cookie
        && let Ok(value) = HeaderValue::from_str(&cookie)
    {
        response.headers_mut().append(SET_COOKIE, value);
    }
    response
}

/// Convert browser (axum) messages to tungstenite messages. `None` means
/// "stop the relay": close frames end the bridge and dropping both sockets
/// tears the connections down (each library runs its own close handling
/// while alive).
fn to_upstream(message: BrowserMessage) -> Option<tokio_tungstenite::tungstenite::Message> {
    use tokio_tungstenite::tungstenite::Message as Ts;
    Some(match message {
        BrowserMessage::Text(text) => Ts::Text(text.as_str().to_owned().into()),
        BrowserMessage::Binary(data) => Ts::Binary(data),
        BrowserMessage::Ping(data) => Ts::Ping(data),
        BrowserMessage::Pong(data) => Ts::Pong(data),
        BrowserMessage::Close(_) => return None,
    })
}

fn to_browser(message: tokio_tungstenite::tungstenite::Message) -> Option<BrowserMessage> {
    use tokio_tungstenite::tungstenite::Message as Ts;
    Some(match message {
        Ts::Text(text) => BrowserMessage::Text(text.as_str().to_owned().into()),
        Ts::Binary(data) => BrowserMessage::Binary(data),
        Ts::Ping(data) => BrowserMessage::Ping(data),
        Ts::Pong(data) => BrowserMessage::Pong(data),
        _ => return None,
    })
}

async fn bridge_sockets(
    browser: WebSocket,
    upstream: tokio_tungstenite::WebSocketStream<MeshStream>,
    session: Session,
) {
    use futures_util::{SinkExt as _, StreamExt as _};
    // Split both sockets so each relay direction borrows distinct halves.
    let (mut browser_write, mut browser_read) = browser.split();
    let (mut upstream_write, mut upstream_read) = upstream.split();
    let mut ingress = SessionLiveness::new();
    let browser_to_up = async {
        while let Some(Ok(message)) = browser_read.next().await {
            let Some(message) = to_upstream(message) else {
                break;
            };
            if upstream_write.send(message).await.is_err() {
                break;
            }
            ingress.note_message();
            ingress.flush_due(&session).await;
        }
    };
    let mut egress = SessionLiveness::new();
    let up_to_browser = async {
        while let Some(Ok(message)) = upstream_read.next().await {
            let Some(message) = to_browser(message) else {
                break;
            };
            if browser_write.send(message).await.is_err() {
                break;
            }
            // A pure-egress stream (server pushing without client requests)
            // must still beat so the sweep knows the proxy is alive; its
            // pushes are not requests and are not counted.
            egress.flush_due(&session).await;
        }
    };
    tokio::join!(browser_to_up, up_to_browser);
    ingress.finish(&session).await;
    session.end("closed").await;
}

/// Error pages served by the proxy surface only (the API keeps its JSON
/// envelope). `LibreDev`'s own copy; the app origin has no dashboard
/// assets, so pages are self-contained.
fn error_page(status: u16, headline: &str, detail: &str) -> Response {
    let status = StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_GATEWAY);
    let body = format!(
        "<!doctype html><html><head><meta charset=\"utf-8\"><title>{code} {headline}</title>\
         <style>body{{font:15px/1.5 system-ui,sans-serif;margin:10vh auto;max-width:42rem;padding:0 1rem;color:#1f2937}}\
         code{{background:#f3f4f6;padding:0.1rem 0.3rem;border-radius:4px}}</style></head>\
         <body><h1>{code} &middot; {headline}</h1><p>{detail}</p>\
         <p><a href=\"/\">Back to LibreDev</a></p></body></html>",
        code = status.as_u16(),
        headline = escape_html(headline),
        detail = escape_html(detail),
    );
    (
        status,
        [(axum::http::header::CONTENT_TYPE, "text/html; charset=utf-8")],
        body,
    )
        .into_response()
}

fn escape_html(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

#[cfg(test)]
mod proxy_trust_tests {
    use super::*;

    fn state(header_names: &[&str]) -> AppState {
        let mut config = libredev_config::Deployment::default();
        config
            .trusted_proxies
            .push("127.0.0.0/8".parse().expect("trusted CIDR"));
        config.proxy_trusted_headers = header_names.iter().map(|name| (*name).to_owned()).collect();
        AppState::new(config)
    }

    fn parts(peer: IpAddr, entries: &[(&str, &str)]) -> Parts {
        let mut request = Request::new(Body::empty());
        request
            .extensions_mut()
            .insert(ConnectInfo(SocketAddr::new(peer, 41_000)));
        for (name, value) in entries {
            request.headers_mut().append(
                HeaderName::from_bytes(name.as_bytes()).expect("header name"),
                HeaderValue::from_str(value).expect("header value"),
            );
        }
        request.into_parts().0
    }

    #[test]
    fn app_guard_uses_the_same_allowlist_and_peer_gate() {
        let state = state(&["X-Real-IP"]);
        let trusted_parts = parts(
            IpAddr::from([127, 0, 0, 1]),
            &[
                ("forwarded", "for=198.51.100.9"),
                ("x-forwarded-for", "192.0.2.9"),
                ("x-real-ip", "203.0.113.7"),
            ],
        );
        assert_eq!(
            client_ip(&state, &trusted_parts),
            IpAddr::from([203, 0, 113, 7])
        );

        // Unlisted standard headers cannot become a fallback identity.
        let unlisted_parts = parts(
            IpAddr::from([127, 0, 0, 1]),
            &[
                ("forwarded", "for=198.51.100.9"),
                ("x-forwarded-for", "192.0.2.9"),
            ],
        );
        assert_eq!(
            client_ip(&state, &unlisted_parts),
            IpAddr::from([127, 0, 0, 1])
        );

        // The peer gate still wins even when an allowed header is present.
        let untrusted_parts = parts(
            IpAddr::from([192, 0, 2, 1]),
            &[("x-real-ip", "203.0.113.7")],
        );
        assert_eq!(
            client_ip(&state, &untrusted_parts),
            IpAddr::from([192, 0, 2, 1])
        );
    }

    #[test]
    fn app_guard_retains_the_compatibility_default() {
        let state = state(&[]);
        let request_parts = parts(
            IpAddr::from([127, 0, 0, 1]),
            &[
                ("forwarded", "for=198.51.100.9"),
                ("x-forwarded-for", "203.0.113.7"),
            ],
        );
        assert_eq!(
            client_ip(&state, &request_parts),
            IpAddr::from([198, 51, 100, 9])
        );
    }
}

#[cfg(test)]
mod websocket_handshake_tests {
    use super::*;

    const KEY: &str = "dGhlIHNhbXBsZSBub25jZQ==";

    fn response(protocol: Option<&str>) -> ResponseHead {
        let accept = tokio_tungstenite::tungstenite::handshake::derive_accept_key(KEY.as_bytes());
        let mut headers = vec![
            (b"upgrade".to_vec(), b"websocket".to_vec()),
            (b"connection".to_vec(), b"keep-alive, Upgrade".to_vec()),
            (b"sec-websocket-accept".to_vec(), accept.as_bytes().to_vec()),
        ];
        if let Some(protocol) = protocol {
            headers.push((
                b"sec-websocket-protocol".to_vec(),
                protocol.as_bytes().to_vec(),
            ));
        }
        ResponseHead {
            status: StatusCode::SWITCHING_PROTOCOLS,
            headers,
        }
    }

    #[test]
    fn accepts_no_subprotocol_and_relays_the_actual_selection() {
        let offered = vec!["Management".to_owned(), "ExtensionHost".to_owned()];
        assert_eq!(
            validate_upstream_handshake(&response(None), KEY, &offered).unwrap(),
            None
        );
        assert_eq!(
            validate_upstream_handshake(&response(Some("ExtensionHost")), KEY, &offered).unwrap(),
            Some("ExtensionHost".to_owned())
        );
    }

    #[test]
    fn rejects_unoffered_subprotocols_and_bad_accept_keys() {
        let offered = vec!["Management".to_owned()];
        assert!(
            validate_upstream_handshake(&response(Some("ExtensionHost")), KEY, &offered)
                .unwrap_err()
                .contains("unoffered")
        );
        assert!(
            validate_upstream_handshake(&response(None), "wrong-key", &offered)
                .unwrap_err()
                .contains("Sec-WebSocket-Accept")
        );
    }
}

#[cfg(test)]
mod response_parser_tests {
    use super::*;

    const KEY: &str = "dGhlIHNhbXBsZSBub25jZQ==";

    fn buffered(wire: &[u8]) -> BufReader<&[u8]> {
        BufReader::with_capacity(MAX_LINE_BYTES + 1, wire)
    }

    #[tokio::test]
    async fn oversized_unterminated_line_stops_at_the_bounded_read() {
        let input = vec![b'x'; MAX_LINE_BYTES * 4];
        let mut reader = buffered(&input);
        let mut line = String::from("stale");

        let error = read_capped_line(&mut reader, &mut line)
            .await
            .err()
            .expect("oversized line must fail");
        assert_eq!(error, "upstream line exceeds the line budget");
        assert!(line.is_empty());

        // The input has no newline and still has bytes left. A read_line-based
        // implementation would consume it all before applying the limit.
        let unread = reader.into_inner().len();
        assert_eq!(input.len() - unread, MAX_LINE_BYTES + 1);
    }

    #[tokio::test]
    async fn line_at_the_limit_including_its_terminator_is_accepted() {
        let mut wire = vec![b'x'; MAX_LINE_BYTES - 1];
        wire.push(b'\n');
        let mut reader = buffered(&wire);
        let mut line = String::new();

        let read = read_capped_line(&mut reader, &mut line).await.unwrap();
        assert_eq!(read, MAX_LINE_BYTES);
        assert_eq!(line.len(), MAX_LINE_BYTES);
    }

    #[tokio::test]
    async fn chunk_size_and_trailer_lines_use_the_same_bound() {
        let oversized = vec![b'x'; MAX_LINE_BYTES + 1];
        let (tx, _rx) = mpsc::channel(1);
        let mut reader = buffered(&oversized);
        let error = pump_response_body(&mut reader, &tx, Framing::Chunked)
            .await
            .unwrap_err();
        assert_eq!(error, "chunk-size line read failed");

        let mut wire = b"0\r\n".to_vec();
        wire.extend_from_slice(&oversized);
        let mut reader = buffered(&wire);
        let error = pump_response_body(&mut reader, &tx, Framing::Chunked)
            .await
            .unwrap_err();
        assert_eq!(error, "trailer read failed");
    }

    #[tokio::test]
    async fn http_pump_discards_100_and_103_interim_heads() {
        let wire = concat!(
            "HTTP/1.1 100 Continue\r\n",
            "X-Continue: yes\r\n",
            "\r\n",
            "HTTP/1.1 103 Early Hints\r\n",
            "Link: </style.css>; rel=preload\r\n",
            "X-Hints: yes\r\n",
            "\r\n",
            "HTTP/1.1 200 OK\r\n",
            "Content-Length: 5\r\n",
            "X-Final: yes\r\n",
            "\r\n",
            "hello"
        )
        .as_bytes();
        let mut reader = buffered(wire);
        let head = read_response_head(&mut reader)
            .await
            .unwrap()
            .expect("final response");
        assert_eq!(head.status, StatusCode::OK);
        assert_eq!(response_header(&head, "content-length"), Some(&b"5"[..]));
        assert_eq!(response_header(&head, "x-final"), Some(&b"yes"[..]));
        assert!(response_header(&head, "link").is_none());
        assert!(response_header(&head, "x-continue").is_none());

        let (tx, mut rx) = mpsc::channel(1);
        pump_response_body(&mut reader, &tx, Framing::Length(5))
            .await
            .unwrap();
        drop(tx);
        let body = rx.recv().await.expect("pumped body");
        assert_eq!(&body[..], b"hello");
        assert!(rx.recv().await.is_none());
    }

    #[tokio::test]
    async fn websocket_head_read_discards_interims_and_preserves_buffered_bytes() {
        let accept = tokio_tungstenite::tungstenite::handshake::derive_accept_key(KEY.as_bytes());
        let mut wire = format!(
            concat!(
                "HTTP/1.1 100 Continue\r\n",
                "X-Continue: yes\r\n",
                "\r\n",
                "HTTP/1.1 103 Early Hints\r\n",
                "Link: </style.css>; rel=preload\r\n",
                "X-Hints: yes\r\n",
                "\r\n",
                "HTTP/1.1 101 Switching Protocols\r\n",
                "Upgrade: websocket\r\n",
                "Connection: Upgrade\r\n",
                "Sec-WebSocket-Accept: {}\r\n",
                "\r\n"
            ),
            accept
        )
        .into_bytes();
        let frame = b"\x81\x05hello";
        wire.extend_from_slice(frame);
        let mut reader = buffered(&wire);

        let head = read_response_head(&mut reader)
            .await
            .unwrap()
            .expect("handshake response");
        assert_eq!(head.status, StatusCode::SWITCHING_PROTOCOLS);
        assert_eq!(validate_upstream_handshake(&head, KEY, &[]).unwrap(), None);
        assert!(response_header(&head, "link").is_none());
        assert_eq!(reader.buffer(), frame);
    }

    #[tokio::test]
    async fn malformed_and_truncated_interim_heads_are_rejected() {
        let malformed =
            b"HTTP/1.1 103 Early Hints\r\nLink without colon\r\n\r\nHTTP/1.1 200 OK\r\n\r\n";
        let mut reader = buffered(malformed);
        let error = read_response_head(&mut reader)
            .await
            .err()
            .expect("malformed interim header");
        assert!(error.contains("header line"));

        let truncated = b"HTTP/1.1 100 Continue\r\nX-Continue: yes\r\n";
        let mut reader = buffered(truncated);
        let error = read_response_head(&mut reader)
            .await
            .err()
            .expect("truncated interim head");
        assert!(error.contains("mid-head"));

        let mut reader = buffered(b"");
        assert!(read_response_head(&mut reader).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn interim_heads_cannot_bypass_the_head_budget() {
        let mut wire = String::new();
        for _ in 0..(MAX_HEAD_BYTES / 7_000 + 2) {
            wire.push_str("HTTP/1.1 103 Early Hints\r\nX-Interim: ");
            wire.push_str(&"x".repeat(7_000));
            wire.push_str("\r\n\r\n");
        }
        wire.push_str("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
        let mut reader = buffered(wire.as_bytes());
        let error = read_response_head(&mut reader)
            .await
            .err()
            .expect("aggregate interim head budget");
        assert!(error.contains("head budget"));
    }
}

#[cfg(test)]
mod framing_tests {
    use super::{Framing, decide_framing};
    use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};

    fn headers(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for (name, value) in pairs {
            map.append(
                HeaderName::from_bytes(name.as_bytes()).unwrap(),
                HeaderValue::from_str(value).unwrap(),
            );
        }
        map
    }

    #[test]
    fn chunked_framing_wins_over_absent_length() {
        // The decision must run on the RAW upstream headers: `transfer-
        // encoding` is stripped before the browser sees the response, and
        // deciding after the strip misreads chunked bodies as until-EOF
        // (double-framed output observed as gzip corruption in the lane).
        let map = headers(&[("transfer-encoding", "chunked")]);
        assert!(matches!(
            decide_framing(StatusCode::OK, &Method::GET, &map),
            Framing::Chunked
        ));
    }

    #[test]
    fn content_length_and_until_eof_cases() {
        let map = headers(&[("content-length", "42")]);
        assert!(matches!(
            decide_framing(StatusCode::OK, &Method::GET, &map),
            Framing::Length(42)
        ));
        let empty = HeaderMap::new();
        assert!(matches!(
            decide_framing(StatusCode::OK, &Method::GET, &empty),
            Framing::UntilEof
        ));
        // HEAD and 304 carry no body whatever the headers claim.
        let map = headers(&[("content-length", "42")]);
        assert!(matches!(
            decide_framing(StatusCode::OK, &Method::HEAD, &map),
            Framing::Empty
        ));
        assert!(matches!(
            decide_framing(StatusCode::NOT_MODIFIED, &Method::GET, &map),
            Framing::Empty
        ));
    }
}

#[cfg(test)]
mod session_usage_pg_tests {
    //! The app-session activity bump: an authorized session extends the
    //! autostop deadline and dormancy clock of exactly the workspace the
    //! dial authorizer accepted, and workspace states that authorization
    //! refuses (dormant) cannot extend anything even if `start` is reached
    //! with their ids. Facts are always the session's server-resolved ids,
    //! never client input (see `Session::start` docs). Also pins that the
    //! bump coexists with the stats row, heartbeat, and end contract.

    use super::Session;
    use chrono::{DateTime, Duration, Utc};
    use libredev_db::{MigrateDirection, TestPg, bundled_migrations, migrate};
    use sqlx::postgres::PgPoolOptions;
    use sqlx::{PgPool, Row};
    use uuid::Uuid;

    /// Migrated database plus one user/org pair to seed against. The
    /// `TestPg` handle must stay bound: dropping it stops the container.
    async fn fix(tag: &str) -> Option<(TestPg, PgPool, Uuid, Uuid)> {
        let Some(pg) = TestPg::start_or_skip().await.expect("classify pg") else {
            eprintln!("SKIP {tag}: Postgres is unavailable");
            return None;
        };
        let fresh = pg.fresh_db(tag).await.expect("fresh db");
        let pool = PgPoolOptions::new()
            .max_connections(4)
            .connect(&fresh.url)
            .await
            .expect("pool");
        let migrations = bundled_migrations().expect("migrations");
        migrate(&pool, &migrations, MigrateDirection::Up)
            .await
            .expect("migrations apply");
        std::mem::forget(fresh);
        let (user_id, organization_id) = (Uuid::now_v7(), Uuid::now_v7());
        sqlx::query(
            "INSERT INTO users (id, username, email, status) VALUES ($1, 'ada', 'ada@example.com', 'active')",
        )
        .bind(user_id)
        .execute(&pool)
        .await
        .expect("seed user");
        Some((pg, pool, user_id, organization_id))
    }

    /// Live workspace with a start build whose deadline sits one minute
    /// out, on a template with a 15-minute activity bump window. Returns
    /// the workspace id; `dormant` freezes the dormancy gates so activity
    /// may neither extend nor refresh it.
    async fn live_workspace(
        pool: &PgPool,
        organization_id: Uuid,
        user_id: Uuid,
        name: &str,
        dormant: bool,
    ) -> Uuid {
        let (template_id, version_id) = {
            let template_id = Uuid::now_v7();
            let version_id = Uuid::now_v7();
            let import_job_id = Uuid::now_v7();
            sqlx::query(
                "INSERT INTO provisioner_jobs
                     (id, organization_id, initiator_id, job_type, provisioner, input,
                      workspace_tags, completed_at)
                 VALUES ($1, $2, $3, 'template_version_import', 'terraform', '{}'::jsonb,
                         '{\"scope\": \"organization\"}'::jsonb, now())",
            )
            .bind(import_job_id)
            .bind(organization_id)
            .bind(user_id)
            .execute(pool)
            .await
            .expect("seed import job");
            let source_file_id = Uuid::now_v7();
            sqlx::query(
                "INSERT INTO files (id, hash, created_by, mimetype, data, kind)
                 VALUES ($1, $2, $3, 'application/x-tar', $4, 0)",
            )
            .bind(source_file_id)
            .bind(format!("seed-{version_id}"))
            .bind(user_id)
            .bind(b"seed-source-archive".to_vec())
            .execute(pool)
            .await
            .expect("seed source file");
            sqlx::query(
                "INSERT INTO template_versions
                     (id, template_id, organization_id, name, created_by, import_job_id,
                      source_file_id)
                 VALUES ($1, $2, $3, 'v1', $4, $5, $6)",
            )
            .bind(version_id)
            .bind(template_id)
            .bind(organization_id)
            .bind(user_id)
            .bind(import_job_id)
            .bind(source_file_id)
            .execute(pool)
            .await
            .expect("seed version");
            sqlx::query(
                "INSERT INTO templates
                     (id, organization_id, name, provisioner, active_version_id, created_by,
                      default_ttl_ms, dormant_after_ms, activity_bump_ms)
                 VALUES ($1, $2, $3, 'terraform', $4, $5, 0, 0, 900000)",
            )
            .bind(template_id)
            .bind(organization_id)
            .bind(format!("{name}-template"))
            .bind(version_id)
            .bind(user_id)
            .execute(pool)
            .await
            .expect("seed template");
            (template_id, version_id)
        };
        let workspace_id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO workspaces
                 (id, organization_id, owner_id, template_id, name, last_used_at, dormant_at)
             VALUES ($1, $2, $3, $4, $5, now() - interval '1 hour',
                     CASE WHEN $6 THEN now() - interval '1 day' ELSE NULL END)",
        )
        .bind(workspace_id)
        .bind(organization_id)
        .bind(user_id)
        .bind(template_id)
        .bind(name)
        .bind(dormant)
        .execute(pool)
        .await
        .expect("seed workspace");
        let job_id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO provisioner_jobs
                 (id, organization_id, initiator_id, job_type, provisioner, input,
                  started_at, completed_at, error)
             VALUES ($1, $2, $3, 'workspace_build', 'terraform', '{}'::jsonb,
                     now() - interval '5 minutes', now(), '')",
        )
        .bind(job_id)
        .bind(organization_id)
        .bind(user_id)
        .execute(pool)
        .await
        .expect("seed job");
        sqlx::query(
            "INSERT INTO workspace_builds
                 (id, workspace_id, template_version_id, build_number, transition,
                  initiator_id, reason, job_id, deadline_at)
             VALUES ($1, $2, $3, 1, 'start'::workspace_transition, $4,
                     'initiator', $5, now() + interval '1 minute')",
        )
        .bind(Uuid::now_v7())
        .bind(workspace_id)
        .bind(version_id)
        .bind(user_id)
        .bind(job_id)
        .execute(pool)
        .await
        .expect("seed build");
        workspace_id
    }

    async fn deadline(pool: &PgPool, workspace_id: Uuid) -> (Option<DateTime<Utc>>, String) {
        let row = sqlx::query(
            "SELECT b.deadline_at, b.deadline_reason::text AS deadline_reason
               FROM workspace_builds b JOIN workspaces w ON w.id = b.workspace_id
              WHERE b.workspace_id = $1 ORDER BY b.build_number DESC LIMIT 1",
        )
        .bind(workspace_id)
        .fetch_one(pool)
        .await
        .expect("build row");
        (
            row.get::<Option<DateTime<Utc>>, _>("deadline_at"),
            row.get::<Option<String>, _>("deadline_reason")
                .unwrap_or_default(),
        )
    }

    async fn last_used(pool: &PgPool, workspace_id: Uuid) -> DateTime<Utc> {
        sqlx::query_scalar("SELECT last_used_at FROM workspaces WHERE id = $1")
            .bind(workspace_id)
            .fetch_one(pool)
            .await
            .expect("workspace row")
    }

    async fn ping_sources(pool: &PgPool, workspace_id: Uuid) -> Vec<String> {
        sqlx::query_scalar(
            "SELECT meta->>'source' FROM workspace_usage_pings WHERE workspace_id = $1",
        )
        .bind(workspace_id)
        .fetch_all(pool)
        .await
        .expect("pings")
    }

    fn session(
        pool: &PgPool,
        workspace_id: Uuid,
        agent_id: Uuid,
        user_id: Option<Uuid>,
    ) -> Session {
        Session {
            id: Uuid::new_v4(),
            db: pool.clone(),
            method: "subdomain",
            label: "code".to_owned(),
            workspace_id,
            agent_id,
            user_id,
        }
    }

    #[tokio::test]
    async fn authorized_app_session_extends_the_deadline_and_keeps_stats_honest() {
        let Some((_pg, pool, user, org)) = fix("app-usage-deadline").await else {
            return;
        };
        let workspace = live_workspace(&pool, org, user, "dev", false).await;
        let agent_id = Uuid::now_v7();
        let before = deadline(&pool, workspace).await;
        assert!(
            before
                .0
                .is_some_and(|d| d < Utc::now() + Duration::minutes(2))
        );

        let session = session(&pool, workspace, agent_id, Some(user));
        session.start().await;

        // Deadline slid forward to the template bump window, attributed to
        // activity, and the dormancy clock refreshed.
        let (after, reason) = deadline(&pool, workspace).await;
        assert!(
            after.is_some_and(|d| d > before.0.expect("seeded deadline")),
            "authorized app activity must extend the deadline: {before:?} -> {after:?}"
        );
        assert_eq!(reason, "activity");
        assert!(last_used(&pool, workspace).await > Utc::now() - Duration::minutes(1));
        assert_eq!(
            ping_sources(&pool, workspace).await,
            vec!["workspace_app".to_owned()],
            "the bump is attributed to the app-session source"
        );

        // The lane-2 stats contract survives the bump: one open row,
        // heartbeats accumulate on it, end freezes it.
        let row = sqlx::query(
            "SELECT requests, session_ended_at FROM workspace_app_stats WHERE session_id = $1",
        )
        .bind(session.id)
        .fetch_one(&pool)
        .await
        .expect("stats row");
        assert_eq!(row.get::<i32, _>("requests"), 1);
        assert!(
            row.get::<Option<DateTime<Utc>>, _>("session_ended_at")
                .is_none()
        );
        crate::apps::store::heartbeat_app_session(&pool, session.id, 3)
            .await
            .expect("heartbeat");
        crate::apps::store::end_app_session(&pool, session.id)
            .await
            .expect("end");
        let row = sqlx::query(
            "SELECT requests, session_ended_at FROM workspace_app_stats WHERE session_id = $1",
        )
        .bind(session.id)
        .fetch_one(&pool)
        .await
        .expect("final stats row");
        assert_eq!(
            row.get::<i32, _>("requests"),
            4,
            "heartbeats still accumulate"
        );
        assert!(
            row.get::<Option<DateTime<Utc>>, _>("session_ended_at")
                .is_some()
        );
    }

    #[tokio::test]
    async fn bump_reaches_only_the_authorized_workspace_not_foreign_rows() {
        let Some((_pg, pool, user, org)) = fix("app-usage-isolation").await else {
            return;
        };
        let mine = live_workspace(&pool, org, user, "mine", false).await;
        let other_owner = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO users (id, username, email, status) VALUES ($1, 'bob', 'bob@example.com', 'active')",
        )
        .bind(other_owner)
        .execute(&pool)
        .await
        .expect("seed other user");
        let foreign = live_workspace(&pool, org, other_owner, "foreign", false).await;
        let foreign_deadline_before = deadline(&pool, foreign).await;
        let foreign_used_before = last_used(&pool, foreign).await;

        // The session's facts are exactly what authorize_open resolved and
        // the dial authorizer accepted: the bump follows those ids and
        // cannot be steered anywhere else.
        session(&pool, mine, Uuid::now_v7(), Some(user))
            .start()
            .await;

        let (after, _) = deadline(&pool, mine).await;
        assert!(
            after.is_some_and(|d| d > Utc::now()),
            "own workspace extended: {after:?}"
        );
        assert_eq!(
            deadline(&pool, foreign).await.0,
            foreign_deadline_before.0,
            "another tenant's deadline is untouched"
        );
        assert_eq!(
            last_used(&pool, foreign).await,
            foreign_used_before,
            "another tenant's dormancy clock is untouched"
        );
        assert!(
            ping_sources(&pool, foreign).await.is_empty(),
            "no usage evidence is attributed to another workspace"
        );
    }

    #[tokio::test]
    async fn states_authorization_refuses_cannot_extend_anything() {
        let Some((_pg, pool, user, org)) = fix("app-usage-dormant").await else {
            return;
        };
        // A dormant workspace is outside the authorized set (a dial into it
        // is refused before any session starts); even a `start` reached
        // with its ids must not slide its deadline or refresh dormancy.
        let workspace = live_workspace(&pool, org, user, "asleep", true).await;
        let before = deadline(&pool, workspace).await;
        let used_before = last_used(&pool, workspace).await;

        session(&pool, workspace, Uuid::now_v7(), Some(user))
            .start()
            .await;

        assert_eq!(
            deadline(&pool, workspace).await,
            before,
            "a refused workspace state cannot extend the deadline"
        );
        assert_eq!(
            last_used(&pool, workspace).await,
            used_before,
            "a dormant workspace's dormancy clock never moves"
        );
        // Honesty of evidence is unchanged: the ping and stats row still
        // record what happened; only the protective bumps no-op.
        assert_eq!(
            ping_sources(&pool, workspace).await,
            vec!["workspace_app".to_owned()]
        );
    }
}
