//! Edge daemon assembly (specs 08/17/19/22): one process running the relay
//! listener, an optional coordination bridge over a shared in-process
//! [`Coordinator`], and the loopback ops listener (`/healthz`, `/readyz`,
//! `/metrics`, relay status) with graceful drain per spec 17 §2.6.
//!
//! The edge is the standalone shape of spec 08's "embedded mode": the relay
//! answers the same routes it would inside the server, but readiness and
//! drain are owned here. The ops listener defaults to `127.0.0.1:9121`
//! (spec 22 §3.9, matching `edge.healthcheck_address` in the config crate);
//! any non-loopback bind requires a bearer token, mirroring the server's ops
//! guard. Token minting stays a control-plane concern: the edge only
//! verifies relay tokens against its trust file ([`parse_token_trust`]).

use std::future::Future;
use std::future::IntoFuture as _;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::extract::{Extension, Request};
use axum::http::{HeaderMap, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse as _, Response};
use axum::routing::get;
use base64::Engine as _;
use ed25519_dalek::VerifyingKey;
use libredev_mesh::protocol as pb;
use libredev_mesh::{Coordinator, RelayTokenTrust};
use subtle::ConstantTimeEq as _;
use tokio::net::TcpListener;
use tokio::sync::watch;

use crate::{Error, Relay, Result};

/// One region advertised to agents through the coordinator's relay map
/// (spec 08). The edge advertises itself as a standalone relay node:
/// `embedded: false`, `tcp_port: 0` (v1 traffic is WebSocket-only, F7).
#[derive(Debug, Clone)]
pub struct RelayAdvertise {
    /// Numeric region id agents use in `preferred_relay`.
    pub region_id: i32,
    /// Human-readable region name and code (both use this label).
    pub region_name: String,
    /// Hostname agents dial (no scheme, no port): the relay serves the
    /// standard WSS path on 443 behind the deployment's TLS.
    pub endpoint_host: String,
    /// STUN port advertised for netcheck, `0` when the edge serves none.
    pub stun_port: u16,
}

impl RelayAdvertise {
    /// Render the coordinator relay map carrying exactly this region.
    #[must_use]
    pub fn relay_map(&self) -> pb::RelayMap {
        pb::RelayMap {
            regions: vec![pb::RelayRegion {
                region_id: self.region_id,
                name: self.region_name.clone(),
                code: self.region_name.clone(),
                embedded: false,
                nodes: vec![pb::RelayNode {
                    name: "edge".to_owned(),
                    host: self.endpoint_host.clone(),
                    stun_port: u32::from(self.stun_port),
                    tcp_port: 0,
                    wss_path: crate::WS_PATH.to_owned(),
                    stun_only: false,
                }],
                home_params: Some(pb::RelayHomeParams {
                    preferred_relay: self.region_id,
                    relay_latency_ms: std::collections::HashMap::new(),
                }),
            }],
        }
    }
}

/// Everything the edge daemon binds and wires. Defaults follow spec 22 §3.9
/// (relay `127.0.0.1:3001`, ops `127.0.0.1:9121`); set the listen addresses
/// to port `0` to bind ephemerally and read back [`EdgeRuntime`] accessors.
#[derive(Clone)]
pub struct EdgeConfig {
    /// The relay core: trust set, quotas, and metrics shared by all
    /// listeners. Built by the caller with [`Relay::new`].
    pub relay: Arc<Relay>,
    /// WebSocket relay listener (`/api/v1/relay/ws`, subprotocol
    /// `librerelay.v1`).
    pub listen: SocketAddr,
    /// Ops listener: liveness, honest readiness, status, and metrics.
    pub ops_listen: SocketAddr,
    /// Bearer token guarding `/metrics` and the status route, and required
    /// for any non-loopback `ops_listen` bind.
    pub ops_token: Option<String>,
    /// Coordination bridge listener (`/api/v1/mesh/coordinate` over the
    /// `libremesh.v1` subprotocol). Disabled when `None`.
    pub coordinate_listen: Option<SocketAddr>,
    /// Coordination core shared with the bridge. When `None` but
    /// `coordinate_listen` is set, a fresh in-process coordinator with the
    /// permissive store policy is created; production edge deployments
    /// coordinate through the control plane, so that default is a
    /// development convenience.
    pub coordinator: Option<Coordinator>,
    /// Relay map pushed through the coordinator at startup, if the edge
    /// advertises itself to agents.
    pub advertise: Option<RelayAdvertise>,
    /// Optional STUN listener for agent netcheck (spec 08). Off by default.
    pub stun_listen: Option<SocketAddr>,
    /// Time between the drain signal (`/readyz` 503) and listener close.
    pub drain_grace: Duration,
}

/// Coordination and ops state shared between the runtime, its routers, and
/// drain callers.
#[derive(Clone)]
pub struct EdgeOps {
    relay: Arc<Relay>,
    token: Option<Arc<str>>,
    draining: Arc<watch::Sender<bool>>,
    gate: watch::Receiver<bool>,
}

impl EdgeOps {
    fn new(relay: Arc<Relay>, token: Option<String>) -> Self {
        let (draining, gate) = watch::channel(false);
        Self {
            relay,
            token: token.map(Arc::from),
            draining: Arc::new(draining),
            gate,
        }
    }

    /// Start draining: `/readyz` answers 503 from now on (spec 17 §2.6)
    /// until listeners close. Idempotent.
    pub fn begin_drain(&self) {
        let _ = self.draining.send(true);
    }

    #[must_use]
    pub fn is_draining(&self) -> bool {
        *self.draining.borrow()
    }

    /// Resolves once draining has begun; used as the graceful-shutdown
    /// signal on listeners.
    pub async fn wait_draining(&self) {
        self.drain_signal().await;
    }

    /// Owned drain signal (usable where a `'static` future is required,
    /// e.g. `axum::serve(...).with_graceful_shutdown`).
    #[must_use]
    pub fn drain_signal(&self) -> impl Future<Output = ()> + Send + 'static {
        let mut gate = self.gate.clone();
        async move {
            loop {
                if *gate.borrow_and_update() {
                    return;
                }
                if gate.changed().await.is_err() {
                    return;
                }
            }
        }
    }

    /// Fresh router instance over the same shared state (used by tests and
    /// by hosts mounting edge ops elsewhere).
    #[must_use]
    pub fn router(&self) -> Router {
        let state = Arc::new(self.clone());
        let gated = Router::new()
            .route("/metrics", get(metrics_handler))
            .route("/api/v1/relay/status", get(status_handler))
            .layer(Extension(Arc::clone(&state.relay)));
        let gated = match state.token.as_ref() {
            Some(token) => gated
                .layer(middleware::from_fn(require_bearer))
                .layer(Extension(Arc::clone(token))),
            None => gated,
        };
        Router::new()
            .route("/healthz", get(healthz_handler))
            .route("/readyz", get(readyz_handler))
            .merge(gated)
            .layer(Extension(state))
    }
}

/// The assembled edge daemon: bound listeners plus the shared state, not
/// yet serving. Call [`EdgeRuntime::serve_with_shutdown`] or
/// [`EdgeRuntime::spawn`].
pub struct EdgeRuntime {
    ws: TcpListener,
    ops: TcpListener,
    coordinate: Option<TcpListener>,
    stun: Option<tokio::net::UdpSocket>,
    relay: Arc<Relay>,
    coordinator: Option<Coordinator>,
    ops_state: EdgeOps,
    drain_grace: Duration,
}

impl EdgeRuntime {
    /// Actual relay listener address (useful when bound to port `0`).
    #[must_use]
    pub fn relay_addr(&self) -> SocketAddr {
        self.ws
            .local_addr()
            .expect("bound listener keeps its address")
    }

    /// Actual ops listener address.
    #[must_use]
    pub fn ops_addr(&self) -> SocketAddr {
        self.ops
            .local_addr()
            .expect("bound listener keeps its address")
    }

    /// Actual coordination bridge address, when enabled.
    #[must_use]
    pub fn coordinate_addr(&self) -> Option<SocketAddr> {
        self.coordinate.as_ref().map(|listener| {
            listener
                .local_addr()
                .expect("bound listener keeps its address")
        })
    }

    #[must_use]
    pub fn relay(&self) -> &Arc<Relay> {
        &self.relay
    }

    /// Drain handle: `ops().begin_drain()` flips `/readyz` to 503 without
    /// waiting for the shutdown signal.
    #[must_use]
    pub fn ops(&self) -> EdgeOps {
        self.ops_state.clone()
    }

    /// The coordination URL an agent dials for `session_nonce` (spec 08):
    /// the bridge requires the client-generated nonce as a query parameter.
    ///
    /// # Errors
    ///
    /// [`Error::Edge`] when the bridge is disabled.
    pub fn coordinate_url(&self, session_nonce: &[u8; 32]) -> Result<String> {
        let addr = self
            .coordinate_addr()
            .ok_or_else(|| Error::Edge("coordination bridge is disabled for this edge".into()))?;
        libredev_mesh::ws::coordinate_url(&format!("http://{addr}"), session_nonce)
            .map_err(|error| Error::Edge(error.to_string()))
    }

    /// Serve every listener until `shutdown` resolves, then drain: readiness
    /// flips first, listeners close after `drain_grace`, and anything still
    /// connected is cut one further grace later (spec 17 §2.6). A listener
    /// that fails while serving ends the runtime.
    ///
    /// # Errors
    ///
    /// Listener (hyper/IO) failures surface as [`Error::Io`].
    pub async fn serve_with_shutdown<F>(self, shutdown: F) -> Result<()>
    where
        F: Future<Output = ()> + Send,
    {
        let Self {
            ws,
            ops,
            coordinate,
            stun,
            relay,
            coordinator,
            ops_state,
            drain_grace,
        } = self;
        tracing::info!(
            ws = %listener_addr(&ws),
            ops = %listener_addr(&ops),
            coordinate = ?coordinate.as_ref().map(|l| l.local_addr().ok()),
            stun = ?stun.as_ref().and_then(|s| s.local_addr().ok()),
            "edge listening"
        );
        let mut ws_srv = axum::serve(ws, relay.ws_router())
            .with_graceful_shutdown(ops_state.drain_signal())
            .into_future();
        // The ops listener deliberately ignores the drain signal: load
        // balancers must reach `/readyz` (now 503) throughout the grace
        // window; it closes when the runtime shuts it down after grace.
        let mut ops_srv = axum::serve(ops, ops_state.router()).into_future();
        let mut bridge = coordinate.map(|listener| {
            let coordinator = coordinator.unwrap_or_else(Coordinator::default);
            tokio::spawn(libredev_mesh::ws::serve_bridge(coordinator, listener))
        });
        let mut stun_task = stun.map(|socket| tokio::spawn(crate::stun::serve(socket)));

        tokio::pin!(shutdown);
        let (mut ws_pending, mut ops_pending) = (true, true);
        let outcome = tokio::select! {
            result = &mut ws_srv => {
                ws_pending = false;
                result.map_err(Error::Io)
            }
            result = &mut ops_srv => {
                ops_pending = false;
                result.map_err(Error::Io)
            }
            () = &mut shutdown => Ok(()),
        };
        ops_state.begin_drain();
        tracing::info!(grace = ?drain_grace, "edge draining");
        tokio::time::sleep(drain_grace).await;
        // Graceful first: stop accepting and let idle connections finish.
        // A second grace then force-closes long-lived relay sessions; agents
        // re-dial with fresh tokens (relay tokens live at most 60s).
        if ops_pending
            && tokio::time::timeout(drain_grace, &mut ops_srv)
                .await
                .is_err()
        {
            tracing::warn!("ops listener force-closed after grace");
        }
        if ws_pending
            && tokio::time::timeout(drain_grace, &mut ws_srv)
                .await
                .is_err()
        {
            tracing::warn!("relay listener force-closed with live sessions");
        }
        if let Some(task) = bridge.as_mut() {
            task.abort();
        }
        if let Some(task) = stun_task.as_mut() {
            task.abort();
        }
        outcome
    }

    /// Serve on a background task (daemon supervisors and tests). Returns
    /// the join handle; aborting it stops the runtime abruptly, so prefer
    /// driving shutdown through [`EdgeOps::begin_drain`] plus a signal.
    #[must_use]
    pub fn spawn(self) -> tokio::task::JoinHandle<Result<()>> {
        self.spawn_with_shutdown(std::future::pending::<()>())
    }

    /// Background [`Self::serve_with_shutdown`]: the returned handle
    /// completes once the drain finishes and every listener closed.
    #[must_use]
    pub fn spawn_with_shutdown<F>(self, shutdown: F) -> tokio::task::JoinHandle<Result<()>>
    where
        F: Future<Output = ()> + Send + 'static,
    {
        tokio::spawn(self.serve_with_shutdown(shutdown))
    }
}

fn listener_addr(listener: &TcpListener) -> String {
    listener
        .local_addr()
        .map_or_else(|error| error.to_string(), |addr| addr.to_string())
}

/// The edge daemon assembly: config in, [`EdgeRuntime`] out.
pub struct Edge {
    cfg: EdgeConfig,
}

impl Edge {
    #[must_use]
    pub fn new(cfg: EdgeConfig) -> Self {
        Self { cfg }
    }

    /// Bind every listener, apply the advertised relay map to the
    /// coordinator, and return the runtime ready to serve. A non-loopback
    /// ops bind without a token fails here, before any socket opens.
    ///
    /// # Errors
    ///
    /// [`Error::Edge`] for the ops bind policy violation, [`Error::Io`] for
    /// socket failures, [`Error::Mesh`] when pushing the relay map fails.
    pub async fn assemble(self) -> Result<EdgeRuntime> {
        let Self { cfg } = self;
        guard_ops_bind(cfg.ops_listen, cfg.ops_token.as_deref())?;
        let ws = TcpListener::bind(cfg.listen).await?;
        let ops = TcpListener::bind(cfg.ops_listen).await?;
        let coordinate = match cfg.coordinate_listen {
            Some(addr) => Some(TcpListener::bind(addr).await?),
            None => None,
        };
        let stun = match cfg.stun_listen {
            Some(addr) => Some(tokio::net::UdpSocket::bind(addr).await?),
            None => None,
        };
        let coordinator = match cfg.coordinator {
            Some(coordinator) => Some(coordinator),
            None if coordinate.is_some() => {
                tracing::warn!(
                    "no coordinator supplied: using the in-process default with the \
                     permissive store policy (development only)"
                );
                Some(Coordinator::default())
            }
            None => None,
        };
        if let (Some(advertise), Some(coordinator)) = (cfg.advertise.as_ref(), coordinator.as_ref())
        {
            coordinator.set_relay_map(advertise.relay_map()).await?;
        } else if cfg.advertise.is_some() {
            tracing::warn!("relay advertisement set without coordinate_listen: not advertised");
        }
        let ops_state = EdgeOps::new(Arc::clone(&cfg.relay), cfg.ops_token);
        Ok(EdgeRuntime {
            ws,
            ops,
            coordinate,
            stun,
            relay: cfg.relay,
            coordinator,
            ops_state,
            drain_grace: cfg.drain_grace,
        })
    }

    /// Assemble and serve until Ctrl-C or SIGTERM.
    ///
    /// # Errors
    ///
    /// See [`Edge::assemble`] and [`EdgeRuntime::serve_with_shutdown`].
    pub async fn serve(self) -> Result<()> {
        self.serve_with_shutdown(shutdown_signal()).await
    }

    /// Assemble and serve until `shutdown` resolves, draining first.
    ///
    /// # Errors
    ///
    /// See [`Edge::assemble`] and [`EdgeRuntime::serve_with_shutdown`].
    pub async fn serve_with_shutdown<F>(self, shutdown: F) -> Result<()>
    where
        F: Future<Output = ()> + Send,
    {
        self.assemble().await?.serve_with_shutdown(shutdown).await
    }
}

impl Default for EdgeConfig {
    fn default() -> Self {
        Self {
            relay: Relay::new(RelayTokenTrust::new(), crate::RelayConfig::default()),
            listen: SocketAddr::from(([127, 0, 0, 1], 3001)),
            ops_listen: SocketAddr::from(([127, 0, 0, 1], 9121)),
            ops_token: None,
            coordinate_listen: None,
            coordinator: None,
            advertise: None,
            stun_listen: None,
            drain_grace: Duration::from_secs(5),
        }
    }
}

/// Ctrl-C plus SIGTERM, the daemon stop signal for [`Edge::serve`].
pub async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut stream) => {
                stream.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! {
        () = ctrl_c => {}
        () = terminate => {}
    }
}

/// Readiness decision: the edge serves traffic only when it is not draining
/// and the relay has attached routes (a relay without routes is degraded,
/// never `OK`, per spec 17 §2.2).
#[must_use]
fn ops_ready(draining: bool, routes_attached: bool) -> bool {
    !draining && routes_attached
}

/// Non-loopback ops binds must present a token to scrapers; refuse to open
/// an unauthenticated metrics port on a routable interface (mirrors the
/// server ops guard).
fn guard_ops_bind(addr: SocketAddr, token: Option<&str>) -> Result<()> {
    if !addr.ip().is_loopback() && token.is_none_or(str::is_empty) {
        return Err(Error::Edge(format!(
            "edge ops listener {addr} is not loopback; set an ops bearer token first"
        )));
    }
    Ok(())
}

fn bearer_ok(headers: &HeaderMap, token: &str) -> bool {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .is_some_and(|presented| bool::from(presented.as_bytes().ct_eq(token.as_bytes())))
}

async fn require_bearer(
    Extension(token): Extension<Arc<str>>,
    request: Request,
    next: Next,
) -> Response {
    if bearer_ok(request.headers(), &token) {
        next.run(request).await
    } else {
        unauthorized_ops()
    }
}

fn unauthorized_ops() -> Response {
    let body = serde_json::json!({
        "message": "Missing or invalid ops bearer token.",
        "code": "UNAUTHENTICATED",
    });
    (StatusCode::UNAUTHORIZED, axum::Json(body)).into_response()
}

async fn healthz_handler() -> Response {
    (StatusCode::OK, "OK").into_response()
}

async fn readyz_handler(Extension(ops): Extension<Arc<EdgeOps>>) -> Response {
    if ops_ready(ops.is_draining(), ops.relay.ready()) {
        return (StatusCode::OK, "OK").into_response();
    }
    let (detail, message) = if ops.is_draining() {
        ("state=draining".to_owned(), "edge is draining for shutdown")
    } else {
        (
            format!(
                "state=degraded sessions_active={}",
                ops.relay.routes_active()
            ),
            "relay has no attached routes",
        )
    };
    let body = serde_json::json!({
        "message": message,
        "detail": detail,
        "code": "UNAVAILABLE",
    });
    (StatusCode::SERVICE_UNAVAILABLE, axum::Json(body)).into_response()
}

async fn status_handler(Extension(relay): Extension<Arc<Relay>>) -> Response {
    axum::Json(relay.status()).into_response()
}

async fn metrics_handler(Extension(relay): Extension<Arc<Relay>>) -> Response {
    (
        [(
            header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        relay.metrics_text(),
    )
        .into_response()
}

/// Parse the spec 08 relay trust file: a JSON array of
/// `{"kid": <string>, "pub": <base64url-no-pad 32-byte ed25519 key>}`.
/// Canonical encoding only: padding, alternate alphabets, extra fields,
/// duplicate kids, and an empty set are all rejected so a typo never
/// silently drops a key from the trust set.
///
/// # Errors
///
/// [`Error::Edge`] on any malformed or non-canonical entry.
pub fn parse_token_trust(json: &str) -> Result<RelayTokenTrust> {
    let value: serde_json::Value = serde_json::from_str(json)
        .map_err(|error| Error::Edge(format!("relay trust file is not valid JSON: {error}")))?;
    let entries = value
        .as_array()
        .ok_or_else(|| Error::Edge("relay trust file must be a JSON array".into()))?;
    let mut trust = RelayTokenTrust::new();
    for (index, entry) in entries.iter().enumerate() {
        let object = entry
            .as_object()
            .ok_or_else(|| Error::Edge(format!("trust entry {index} is not an object")))?;
        let unknown: Vec<&String> = object
            .keys()
            .filter(|key| key.as_str() != "kid" && key.as_str() != "pub")
            .collect();
        if !unknown.is_empty() {
            return Err(Error::Edge(format!(
                "trust entry {index} has unknown fields: {}",
                unknown
                    .iter()
                    .map(|key| key.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            )));
        }
        let kid = object
            .get("kid")
            .and_then(serde_json::Value::as_str)
            .filter(|kid| !kid.trim().is_empty())
            .ok_or_else(|| Error::Edge(format!("trust entry {index} is missing a kid")))?;
        let encoded = object
            .get("pub")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| Error::Edge(format!("trust entry {kid} is missing pub")))?;
        if encoded.contains(['=', '+', '/']) {
            return Err(Error::Edge(format!(
                "trust entry {kid}: pub must be canonical base64url without padding"
            )));
        }
        let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(encoded)
            .map_err(|error| {
                Error::Edge(format!("trust entry {kid}: pub is not base64url: {error}"))
            })?;
        let bytes: [u8; 32] = bytes.try_into().map_err(|bytes: Vec<u8>| {
            Error::Edge(format!(
                "trust entry {kid}: pub is {} bytes, expected 32",
                bytes.len()
            ))
        })?;
        let key = VerifyingKey::from_bytes(&bytes).map_err(|error| {
            Error::Edge(format!("trust entry {kid}: invalid ed25519 key: {error}"))
        })?;
        if trust.insert(kid.to_owned(), key).is_some() {
            return Err(Error::Edge(format!("trust file repeats kid {kid}")));
        }
    }
    if trust.is_empty() {
        return Err(Error::Edge(
            "relay trust file must list at least one key".into(),
        ));
    }
    Ok(trust)
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use ed25519_dalek::SigningKey;

    fn key() -> SigningKey {
        SigningKey::from_bytes(&[7; 32])
    }

    #[test]
    fn readiness_requires_routes_and_no_drain() {
        assert!(
            !ops_ready(false, false),
            "a relay with no routes is degraded"
        );
        assert!(ops_ready(false, true));
        assert!(
            !ops_ready(true, true),
            "draining flips readiness even with routes"
        );
        assert!(!ops_ready(true, false));
    }

    #[test]
    fn ops_bind_policy() {
        let loopback = SocketAddr::from(([127, 0, 0, 1], 9121));
        let public = SocketAddr::from(([0, 0, 0, 0], 9121));
        assert!(guard_ops_bind(loopback, None).is_ok());
        assert!(guard_ops_bind(public, Some("secret")).is_ok());
        let error = guard_ops_bind(public, None).expect_err("public bind without a token");
        assert!(error.to_string().contains("ops bearer token"));
        assert!(
            guard_ops_bind(public, Some("")).is_err(),
            "an empty token is no token"
        );
    }

    #[test]
    fn bearer_comparison_accepts_only_the_exact_token() {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::AUTHORIZATION,
            "Bearer hunter2".parse().expect("header"),
        );
        assert!(bearer_ok(&headers, "hunter2"));
        assert!(!bearer_ok(&headers, "hunter3"));
        assert!(!bearer_ok(&HeaderMap::new(), "hunter2"));
    }

    #[test]
    fn advertise_renders_standalone_relay_map() {
        let advertise = RelayAdvertise {
            region_id: 3,
            region_name: "eu-west".to_owned(),
            endpoint_host: "relay.example.com".to_owned(),
            stun_port: 3478,
        };
        let map = advertise.relay_map();
        assert_eq!(map.regions.len(), 1);
        let region = &map.regions[0];
        assert_eq!(region.region_id, 3);
        assert_eq!(region.code, "eu-west");
        assert!(!region.embedded, "the edge is a standalone relay");
        let node = &region.nodes[0];
        assert_eq!(node.host, "relay.example.com");
        assert_eq!(node.wss_path, crate::WS_PATH);
        assert_eq!(node.tcp_port, 0, "v1 relay traffic is WebSocket-only");
        assert_eq!(node.stun_port, 3478);
        assert_eq!(
            region
                .home_params
                .as_ref()
                .expect("home params")
                .preferred_relay,
            3
        );
    }

    #[test]
    fn trust_file_roundtrip_and_canonical_rejections() {
        let pub_b64 = URL_SAFE_NO_PAD.encode(key().verifying_key().as_bytes());
        let trust = parse_token_trust(&format!(r#"[{{"kid":"k1","pub":"{pub_b64}"}}]"#))
            .expect("valid trust file");
        assert!(trust.contains_key("k1"));

        let cases = [
            (r#"{"kid":"k1"}"#, "JSON array"),
            ("[]", "at least one key"),
            (r#"[{"kid":"","pub":"AAAA"}]"#, "missing a kid"),
            (r#"[{"pub":"AAAA"}]"#, "missing a kid"),
            (r#"[{"kid":"k1"}]"#, "missing pub"),
            (
                r#"[{"kid":"k1","pub":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}]"#,
                "without padding",
            ),
            (
                r#"[{"kid":"k1","pub":"+++++++++++++++++++++++++++/+/+/+/+/+/+/+="}]"#,
                "base64url",
            ),
            (r#"[{"kid":"k1","pub":"AAAA"}]"#, "bytes, expected 32"),
            (
                &format!(r#"[{{"kid":"k1","pub":"{pub_b64}","extra":1}}]"#),
                "unknown fields",
            ),
            (
                &format!(r#"[{{"kid":"k1","pub":"{pub_b64}"}},{{"kid":"k1","pub":"{pub_b64}"}}]"#),
                "repeats kid",
            ),
        ];
        for (json, needle) in cases {
            let error = parse_token_trust(json).expect_err("must reject");
            assert!(error.to_string().contains(needle), "for {json}: {error}");
        }
    }

    #[tokio::test]
    async fn assemble_applies_advertised_relay_map() {
        use std::fmt::Write as _;
        let coordinator = Coordinator::default();
        let runtime = Edge::new(EdgeConfig {
            listen: SocketAddr::from(([127, 0, 0, 1], 0)),
            ops_listen: SocketAddr::from(([127, 0, 0, 1], 0)),
            coordinate_listen: Some(SocketAddr::from(([127, 0, 0, 1], 0))),
            coordinator: Some(coordinator.clone()),
            advertise: Some(RelayAdvertise {
                region_id: 2,
                region_name: "lab".to_owned(),
                endpoint_host: "edge.test".to_owned(),
                stun_port: 0,
            }),
            ..EdgeConfig::default()
        })
        .assemble()
        .await
        .expect("ephemeral assembly");
        assert!(runtime.coordinate_addr().is_some());
        let map = coordinator.relay_map();
        assert_eq!(map.regions.len(), 1);
        assert_eq!(map.regions[0].code, "lab");
        assert_eq!(map.regions[0].nodes[0].host, "edge.test");
        let nonce = [9u8; 32];
        let url = runtime.coordinate_url(&nonce).expect("bridge enabled");
        assert!(url.starts_with("ws://127.0.0.1:"));
        let mut hex_nonce = String::with_capacity(nonce.len() * 2);
        for byte in &nonce {
            let _ = write!(&mut hex_nonce, "{byte:02x}");
        }
        assert!(url.ends_with(&format!("?session_nonce={hex_nonce}")));
    }

    #[tokio::test]
    async fn coordinate_url_requires_the_bridge() {
        let runtime = Edge::new(EdgeConfig {
            listen: SocketAddr::from(([127, 0, 0, 1], 0)),
            ops_listen: SocketAddr::from(([127, 0, 0, 1], 0)),
            ..EdgeConfig::default()
        })
        .assemble()
        .await
        .expect("ephemeral loopback assembly");
        assert!(runtime.coordinate_url(&[0u8; 32]).is_err());
    }
}
