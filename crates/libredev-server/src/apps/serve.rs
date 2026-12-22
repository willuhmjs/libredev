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
//! 3. Authorize the open (app sharing levels plus RBAC `connect` for
//!    owner-level opens; port-share levels for port hosts; path opens are
//!    forced to the workspace owner). Anonymous callers who fail only for
//!    lack of identity are redirected through the API-origin hop
//!    (`/api/v1/apps/auth-redirect?mode=query`); identified callers get
//!    an honest 403/404 page.
//! 4. Exchange leg: mint the grant, answer 307 to the clean URL with the
//!    `Set-Cookie`. Every subsequent proxied request re-mints the grant
//!    and refreshes the cookie (coder's per-request refresh), so a page
//!    load never races the 60-second expiry.
//! 5. Dial [`crate::apps::AppDialBackend`] with `app.v1:{host}:{port}` and
//!    pump: a hand-rolled HTTP/1.1 forward (the server crate deliberately
//!    has no hyper client), framing rewritten per direction, WebSocket
//!    upgrades bridged end-to-end. The proxied session is logged to
//!    `workspace_app_stats` (start at dial, end at body completion) and
//!    traced on connect/disconnect.

use std::net::{IpAddr, SocketAddr};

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
use libredev_mesh::dial::{DialErrorKind, MeshStream};
use sqlx::PgPool;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader, ReadHalf, WriteHalf};
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use uuid::Uuid;

use super::handlers::{issuer, signer, used_signins};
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
use crate::authorization::model::{Action, Resource, resources};
use crate::authorization::resolve::Authz;
use crate::middleware::real_ip::{Cidr, forwarded_client_ip};

/// Upper bound on a complete upstream response head; any single head or
/// chunk-size line may not exceed [`MAX_LINE_BYTES`].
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

/// Where the proxy stopped.
enum Deny {
    /// Not authorized now, but a sign-in might change the answer.
    Hop,
    /// The identity does not satisfy the target (or path-owner forcing).
    Forbidden,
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
    if let Some(token) = &signin {
        match tokens::verify_app_signin(
            token,
            &signer().jwks(),
            Some(&issuer(&state)),
            None,
            Some(&identity),
            used_signins(),
            now,
        ) {
            Ok(claims) => {
                viewer = Some(claims.sub);
                exchanged = true;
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
            &signer().jwks(),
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
        // (the hop will bounce to sign-in).
        if let Ok(auth) = require_session(&state.auth, &parts).await {
            viewer = Some(auth.user.id);
        }
    }

    let plan = match authorize_open(&state, &db, &route, viewer).await {
        Ok(plan) => plan,
        Err(Deny::Hop) => return redirect_to_hop(&state, &identity, &parts),
        Err(Deny::Forbidden) => {
            return error_page(
                StatusCode::FORBIDDEN.as_u16(),
                "Access denied",
                "You do not have permission to open this workspace app.",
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
        signer()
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
    let upstream = match state.app_dial.dial_upstream(plan.agent_id, &service).await {
        Ok(stream) => stream,
        Err(error) => {
            tracing::warn!(%error, service, "app dial failed");
            let (status, headline) = match error.kind() {
                DialErrorKind::Timeout => (504, "Workspace did not answer"),
                _ => (502, "Workspace is unreachable"),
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
async fn authorize_open(
    state: &AppState,
    db: &PgPool,
    route: &AppRoute,
    viewer: Option<Uuid>,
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
                if row.sharing_level == "owner" {
                    let user = viewer.ok_or(Deny::Hop)?;
                    if !connect_allowed(
                        state,
                        user,
                        row.workspace_id,
                        row.owner_id,
                        row.organization_id,
                    )
                    .await
                    {
                        return Err(Deny::Forbidden);
                    }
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
                    // `owner` (and any future level) demands the owner or
                    // an explicit `connect` grant, mirroring host_token.
                    _ => {
                        let user = viewer.ok_or(Deny::Hop)?;
                        if user != share.owner_id
                            && !connect_allowed(
                                state,
                                user,
                                share.workspace_id,
                                share.owner_id,
                                share.organization_id,
                            )
                            .await
                        {
                            return Err(Deny::Forbidden);
                        }
                    }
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
            if !connect_allowed(
                state,
                user,
                row.workspace_id,
                row.owner_id,
                row.organization_id,
            )
            .await
            {
                return Err(Deny::Forbidden);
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

/// The RBAC `connect` decision for owner-level opens, mirroring the
/// deployment-owner posture of the PG-backed API (`Member` semantics;
/// admins hold `connect` through their permissions anyway).
async fn connect_allowed(
    state: &AppState,
    user: Uuid,
    workspace_id: Uuid,
    owner_id: Uuid,
    organization_id: Uuid,
) -> bool {
    let resource = Resource::new(resources::WORKSPACE)
        .with_id(workspace_id)
        .with_owner(owner_id)
        .in_org(organization_id);
    Authz::from_state(state)
        .check_user(user, false, Action::Connect, &resource)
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

/// The caller's address, resolved with the same trust model as the
/// `real_ip` middleware (which runs inside this guard, so the extension is
/// not populated yet).
fn client_ip(state: &AppState, parts: &Parts) -> IpAddr {
    let peer = socket_peer(parts);
    let trusted = trusted_cidrs(state);
    if !trusted.iter().any(|cidr| cidr.contains(peer)) {
        return peer;
    }
    // `forwarded_client_ip` reads a full request; the guard only has the
    // parts, and the function inspects headers alone.
    let Ok(mut carrier) = axum::http::Request::builder().body(Body::empty()) else {
        return peer;
    };
    *carrier.headers_mut() = parts.headers.clone();
    forwarded_client_ip(&carrier, &trusted).unwrap_or(peer)
}

fn socket_peer(parts: &Parts) -> IpAddr {
    parts
        .extensions
        .get::<ConnectInfo<SocketAddr>>()
        .map_or(IpAddr::from([0, 0, 0, 0]), |ConnectInfo(addr)| addr.ip())
}

fn trusted_cidrs(state: &AppState) -> Vec<Cidr> {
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
        .collect()
}

/// Whether the direct TCP peer is one of our own proxies. Forwarding
/// headers (`Forwarded`, `X-Forwarded-For`, `X-Forwarded-Proto`) may only
/// be believed when this is true.
fn peer_trusted(state: &AppState, parts: &Parts) -> bool {
    let peer = socket_peer(parts);
    trusted_cidrs(state).iter().any(|cidr| cidr.contains(peer))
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
    let mut reader = BufReader::new(read_half);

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
        let outcome = pump_response_body(&mut reader, &tx, framing).await;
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

/// Read status line + headers, skipping 1xx interim responses. Returns
/// `Ok(None)` on a clean EOF before any head byte.
async fn read_response_head(reader: &mut UpstreamReader) -> Result<Option<ResponseHead>, String> {
    let mut total = 0usize;
    let status;
    let mut head_line = String::new();
    loop {
        head_line.clear();
        let read = read_capped_line(reader, &mut head_line).await?;
        if read == 0 {
            return if total == 0 {
                Ok(None)
            } else {
                Err("the upstream closed mid-head".to_owned())
            };
        }
        total += head_line.len();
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
        if (100..200).contains(&code) && code != StatusCode::SWITCHING_PROTOCOLS.as_u16() {
            continue;
        }
        status = StatusCode::from_u16(code).map_err(|_| format!("invalid status code {code}"))?;
        break;
    }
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
        headers.push((
            name.trim().as_bytes().to_vec(),
            value.trim().as_bytes().to_vec(),
        ));
    }
    Ok(Some(ResponseHead { status, headers }))
}

/// Read one line (terminator included) bounded by [`MAX_LINE_BYTES`];
/// returns bytes read (0 at clean EOF).
async fn read_capped_line(reader: &mut UpstreamReader, buf: &mut String) -> Result<usize, String> {
    let read = reader
        .read_line(buf)
        .await
        .map_err(|error| format!("upstream head read failed: {error}"))?;
    if buf.len() > MAX_LINE_BYTES {
        return Err("upstream line exceeds the line budget".to_owned());
    }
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
async fn pump_response_body(
    reader: &mut UpstreamReader,
    tx: &mpsc::Sender<Bytes>,
    framing: Framing,
) -> Result<(), &'static str> {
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

    let mut reader = BufReader::new(read_half);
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
    let browser_to_up = async {
        while let Some(Ok(message)) = browser_read.next().await {
            let Some(message) = to_upstream(message) else {
                break;
            };
            if upstream_write.send(message).await.is_err() {
                break;
            }
        }
    };
    let up_to_browser = async {
        while let Some(Ok(message)) = upstream_read.next().await {
            let Some(message) = to_browser(message) else {
                break;
            };
            if browser_write.send(message).await.is_err() {
                break;
            }
        }
    };
    tokio::join!(browser_to_up, up_to_browser);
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
