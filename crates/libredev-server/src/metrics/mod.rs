//! Dedicated ops listeners: health (port 9120) and metrics (port 9121).
//!
//! Fork decision F7 (`31-fork-decisions.md`) splits the two listeners and
//! fixes the ports: health on 9120, metrics on 9121 (edge plane). This
//! supersedes spec 17's shared-listener wording. The bind defaults live in
//! `libredev_config::HealthConfig::address` (127.0.0.1:9120) and
//! `libredev_config::MetricsConfig::address` (127.0.0.1:9121), selected by
//! `LIBREDEV_HEALTHCHECK_ADDRESS` / `LIBREDEV_METRICS_ADDRESS`.
//!
//! Auth policy (spec 17 section 2: "every operational endpoint is either
//! loopback-default or auth-gated"): both listeners serve **auth-free only
//! when bound to a loopback address**, which is the shipped default. A
//! non-loopback bind (Docker network, pod scrape, status page) is refused
//! with [`OpsError::PublicBind`] unless the caller supplies an ops bearer
//! token; when a token is configured, scrapes and report reads must present
//! `Authorization: Bearer <token>`. `/healthz` and `/readyz` stay open even
//! with a token because Kubernetes `httpGet` probes cannot send credentials,
//! and those bodies only reveal process up/down. The HTTP counter/duration
//! facade stays where it is ([`crate::middleware::metrics`]); this module
//! only serves what that registry holds, plus [`ProcessStats`].
//!
//! The metrics listener is mounted only when `LIBREDEV_METRICS_ENABLE` (or
//! the synced server option) is set; `serve` applies that gate when it calls
//! [`serve_ops_listeners`].
//!
//! The opt-in collectors behind `metrics.collect_db_queries`,
//! `metrics.collect_agent_stats`, and `metrics.collect_workspace_stats`
//! live in [`collectors`]: `serve` attaches them before spawning these ops
//! listeners, and they register additional families into the *same*
//! [`crate::middleware::Metrics`] registry this listener renders. The
//! collector switches are independent of `metrics.enable`, which controls
//! only whether this listener is mounted (see
//! `reports/metrics-collector-serve-attachment.md`).

pub mod collectors;
mod process;

use std::{net::SocketAddr, sync::Arc};

use axum::{
    Router,
    body::Body,
    extract::{Request, State},
    http::{HeaderMap, StatusCode, header},
    middleware::{Next, from_fn},
    response::{IntoResponse, Response},
    routing::get,
};
use subtle::ConstantTimeEq;
use tokio::{net::TcpListener, sync::watch};

use crate::{AppState, health, middleware::MetricsHandle};

pub use process::ProcessStats;

/// Why an ops listener could not start or serve.
#[derive(Debug, thiserror::Error)]
pub enum OpsError {
    /// The listener could not bind.
    #[error("failed to bind the {listener} listener on {addr}: {source}")]
    Bind {
        /// Which listener failed ("health" or "metrics").
        listener: &'static str,
        /// Address that failed.
        addr: SocketAddr,
        /// Underlying IO error.
        #[source]
        source: std::io::Error,
    },
    /// A non-loopback bind was attempted without an auth token.
    #[error(
        "refusing to serve {listener} auth-free on non-loopback address {addr}: \
         bind loopback (the default) or configure an ops bearer token"
    )]
    PublicBind {
        /// Which listener refused ("health" or "metrics").
        listener: &'static str,
        /// The refused address.
        addr: SocketAddr,
    },
    /// The serving loop returned an IO error.
    #[error("the {listener} listener exited: {source}")]
    Serve {
        /// Which listener exited ("health" or "metrics").
        listener: &'static str,
        /// Underlying IO error.
        #[source]
        source: std::io::Error,
    },
}

/// Whether `addr` is reachable only from this host. A wildcard address is
/// not loopback: binding `0.0.0.0`/`::` exposes the listener publicly.
#[must_use]
pub fn is_loopback(addr: SocketAddr) -> bool {
    addr.ip().is_loopback()
}

/// Auth-free-only-on-loopback policy for ops binds.
///
/// # Errors
///
/// [`OpsError::PublicBind`] when `addr` is not loopback and no token was
/// supplied.
pub fn guard_ops_bind(
    listener: &'static str,
    addr: SocketAddr,
    token: Option<&str>,
) -> Result<(), OpsError> {
    if !is_loopback(addr) && token.is_none() {
        return Err(OpsError::PublicBind { listener, addr });
    }
    Ok(())
}

/// Guard-then-bind so a public bind without a token fails before the socket
/// ever opens.
///
/// # Errors
///
/// [`OpsError::PublicBind`] (policy) or [`OpsError::Bind`] (socket).
///
/// # Examples
///
/// ```no_run
/// use std::net::SocketAddr;
/// use libredev_server::metrics::bind_ops_listener;
///
/// # async fn demo() {
/// // Default loopback health port (F7): always allowed.
/// let l = bind_ops_listener("health", SocketAddr::from(([127, 0, 0, 1], 9120)), None)
///     .await
///     .expect("loopback bind");
/// drop(l);
/// // Public bind without a token is refused before binding.
/// assert!(bind_ops_listener("metrics", SocketAddr::from(([0, 0, 0, 0], 9121)), None).await.is_err());
/// # }
/// ```
pub async fn bind_ops_listener(
    listener: &'static str,
    addr: SocketAddr,
    token: Option<&str>,
) -> Result<TcpListener, OpsError> {
    guard_ops_bind(listener, addr, token)?;
    TcpListener::bind(addr)
        .await
        .map_err(|source| OpsError::Bind {
            listener,
            addr,
            source,
        })
}

/// Whether `headers` present `token` as a bearer credential (constant-time
/// compare).
pub(crate) fn bearer_ok(headers: &HeaderMap, token: &str) -> bool {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .is_some_and(|presented| bool::from(presented.as_bytes().ct_eq(token.as_bytes())))
}

/// The fixed 401 both ops listeners answer when a token is configured and
/// the request does not present it.
pub(crate) fn unauthorized_ops() -> crate::ApiError {
    crate::ApiError::from(libredev_common::Error::unauthorized(
        "Missing or invalid ops bearer token.",
    ))
}

async fn require_bearer(token: Arc<str>, request: Request, next: Next) -> Response {
    if bearer_ok(request.headers(), &token) {
        next.run(request).await
    } else {
        unauthorized_ops().into_response()
    }
}

#[derive(Clone)]
struct ScrapeState {
    metrics: MetricsHandle,
    process: Arc<ProcessStats>,
}

async fn render_metrics(State(scrape): State<ScrapeState>) -> Response {
    let mut body = scrape.metrics.render();
    body.push_str(&scrape.process.render());
    Response::builder()
        .status(StatusCode::OK)
        .header(
            header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )
        .body(Body::from(body))
        .unwrap_or_else(|_| {
            Response::builder()
                .status(StatusCode::INTERNAL_SERVER_ERROR)
                .body(Body::from("render failed\n"))
                .expect("static response")
        })
}

async fn ok_plain() -> &'static str {
    "OK"
}

/// The dedicated metrics listener (spec 17 section 2.3; F7 port 9121,
/// `LIBREDEV_METRICS_ADDRESS`, mounted only when `LIBREDEV_METRICS_ENABLE`
/// is set).
///
/// Serves `GET /metrics` (Prometheus text exposition: the HTTP
/// request/duration families from [`MetricsHandle`] plus [`ProcessStats`])
/// and `GET /healthz` for scrape-target liveness. Auth follows the module
/// policy: loopback is auth-free; a non-loopback bind requires `token` and
/// every `/metrics` scrape must present it (`/healthz` stays open).
///
/// # Errors
///
/// [`OpsError::PublicBind`] when bound (or binding) a non-loopback address
/// without a token, and [`OpsError::Serve`] when the serving loop fails.
pub async fn serve_metrics<F>(
    listener: TcpListener,
    metrics: MetricsHandle,
    token: Option<Arc<str>>,
    graceful: F,
) -> Result<(), OpsError>
where
    F: std::future::Future<Output = ()> + Send + 'static,
{
    serve_metrics_with_stats(
        listener,
        metrics,
        Arc::new(ProcessStats::new()),
        token,
        graceful,
    )
    .await
}

async fn serve_metrics_with_stats<F>(
    listener: TcpListener,
    metrics: MetricsHandle,
    process: Arc<ProcessStats>,
    token: Option<Arc<str>>,
    graceful: F,
) -> Result<(), OpsError>
where
    F: std::future::Future<Output = ()> + Send + 'static,
{
    let addr = listener.local_addr().map_err(|source| OpsError::Serve {
        listener: "metrics",
        source,
    })?;
    guard_ops_bind("metrics", addr, token.as_deref())?;
    // Route order is deliberate: the bearer layer wraps only `/metrics`;
    // `/healthz` stays open even on a token-protected metrics bind.
    let mut app = Router::new().route("/metrics", get(render_metrics));
    if let Some(token) = token {
        app = app.layer(from_fn(move |request: Request, next: Next| {
            require_bearer(token.clone(), request, next)
        }));
    }
    let app = app.route("/healthz", get(ok_plain));
    let app = app.with_state(ScrapeState { metrics, process });
    axum::serve(listener, app)
        .with_graceful_shutdown(graceful)
        .await
        .map_err(|source| OpsError::Serve {
            listener: "metrics",
            source,
        })
}

/// One-shot stop signal shared by the ops listeners and collector refreshers,
/// so `serve` can close them after the main listener has drained. Dropping
/// every handle has the same effect as [`OpsStop::stop`], which keeps the ops
/// tasks from outliving the serve task.
#[derive(Clone)]
pub struct OpsStop(watch::Sender<bool>);

impl Default for OpsStop {
    fn default() -> Self {
        Self::new()
    }
}

impl OpsStop {
    /// A fresh, running handle.
    #[must_use]
    pub fn new() -> Self {
        Self(watch::channel(false).0)
    }

    /// Stop accepting on every subscribed listener; in-flight requests
    /// finish first (`axum::serve` graceful semantics). The value is latched
    /// even when no receiver exists yet, so a refresher spawned during an
    /// early shutdown cannot miss the stop and outlive `serve`.
    pub fn stop(&self) {
        let _ = self.0.send_replace(true);
    }

    /// The per-listener shutdown future for `with_graceful_shutdown`.
    pub fn subscribe(&self) -> impl std::future::Future<Output = ()> + Send + 'static {
        let mut receiver = self.0.subscribe();
        async move {
            loop {
                if *receiver.borrow_and_update() {
                    return;
                }
                if receiver.changed().await.is_err() {
                    return;
                }
            }
        }
    }

    /// Wire the close to a future: this handle (a clone) stops every
    /// subscribed listener once `future` resolves. The boot lane passes the
    /// main listener's completion (spec 17 section 2.6: `/readyz` already
    /// flipped 503 through the shared [`crate::shutdown::DrainState`], the
    /// main listener drained, now the ops probes close).
    pub fn stop_when<F>(self, future: F)
    where
        F: std::future::Future<Output = ()> + Send + 'static,
    {
        tokio::spawn(async move {
            future.await;
            self.stop();
        });
    }
}

/// One ops listener to mount: the configured address (defaults from
/// `libredev-config`, F7: health 9120, metrics 9121) plus the optional ops
/// bearer token required for non-loopback binds.
#[derive(Debug, Clone)]
pub struct OpsListenerSpec {
    /// Log/error identity ("health" or "metrics").
    pub name: &'static str,
    /// Bind address (`health.address` / `metrics.address`).
    pub addr: SocketAddr,
    /// Bearer token for non-loopback binds. There is no config field for
    /// this yet; the boot lane currently has nothing to pass (see the lane
    /// handoff for the suggested `LIBREDEV_METRICS_TOKEN` binding).
    pub token: Option<Arc<str>>,
}

/// Start the ops listeners for `state` and run them until `stop` fires or
/// one exits with an error (first exit wins; the other is dropped).
///
/// The health listener is always mounted (probes must answer before
/// `/readyz` can honestly go 503). The metrics listener is mounted only
/// when `metrics` is `Some`: gate it on `LIBREDEV_METRICS_ENABLE`
/// (`config.metrics.enable` / the synced `ServerOptions::metrics_enable`)
/// at the call site.
///
/// Shutdown ordering is the boot lane's job (spec 17 section 2.6): the
/// signal handler flips the shared [`crate::shutdown::DrainState`] first,
/// so `/readyz` on this listener already answers 503, then `serve` drains
/// the main listener, then `stop` closes the ops listeners.
///
/// # Errors
///
/// Any [`OpsError`] from binding or serving either listener.
pub async fn serve_ops_listeners(
    state: AppState,
    health_spec: OpsListenerSpec,
    metrics_spec: Option<OpsListenerSpec>,
    stop: OpsStop,
) -> Result<(), OpsError> {
    let health_listener = bind_ops_listener(
        health_spec.name,
        health_spec.addr,
        health_spec.token.as_deref(),
    )
    .await?;
    let metrics_bound = match &metrics_spec {
        Some(spec) => Some((
            bind_ops_listener(spec.name, spec.addr, spec.token.as_deref()).await?,
            spec.clone(),
        )),
        None => None,
    };

    let health_fut = health::serve_health_listener(
        health_listener,
        state.db.clone(),
        state.drain.clone(),
        state.mesh.clone(),
        Some(state.realtime.clone()),
        state.config.access_url.clone(),
        health_spec.token,
        state.config.health.clone(),
        stop.subscribe(),
    );
    // A disabled metrics bind must keep this arm pending: an
    // immediately-ready None future would win the select and shut the
    // health listener down before it ever served.
    let metrics_fut = async move {
        match metrics_bound {
            Some((listener, spec)) => {
                serve_metrics_with_stats(
                    listener,
                    state.metrics.clone(),
                    Arc::new(ProcessStats::new()),
                    spec.token,
                    stop.subscribe(),
                )
                .await
            }
            None => std::future::pending::<Result<(), OpsError>>().await,
        }
    };
    tokio::select! {
        result = health_fut => result,
        result = metrics_fut => result,
    }
}
