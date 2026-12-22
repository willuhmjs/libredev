//! Prometheus collectors and the HTTP metrics middleware (spec 17 section
//! 2.3). One registry, prefix `libredev_`, served by a dedicated loopback
//! listener started from `serve`.

use std::{net::SocketAddr, sync::Arc};

use axum::{
    extract::{MatchedPath, Request},
    middleware::Next,
    response::Response,
    routing::get,
};
use prometheus::{Encoder, HistogramVec, IntCounterVec, IntGaugeVec, Opts, Registry, TextEncoder};

/// Duration buckets in seconds, 1ms..30s (Coder-compatible shape).
const DURATION_BUCKETS: &[f64] = &[
    0.001, 0.005, 0.01, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 15.0, 30.0,
];

/// The process metric collectors. Cheap to share via [`MetricsHandle`].
#[derive(Debug)]
pub struct Metrics {
    registry: Registry,
    requests: IntCounterVec,
    duration: HistogramVec,
    ws_connections: IntGaugeVec,
}

/// Shared handle stored on [`crate::AppState`].
pub type MetricsHandle = Arc<Metrics>;

impl Default for Metrics {
    fn default() -> Self {
        let registry = Registry::new();
        let requests = IntCounterVec::new(
            Opts::new(
                "libredev_http_requests_total",
                "HTTP responses by status code, method, and matched route",
            ),
            &["code", "method", "route"],
        )
        .expect("static metric definition");
        let duration = HistogramVec::new(
            prometheus::HistogramOpts::new(
                "libredev_http_request_duration_seconds",
                "HTTP request duration in seconds",
            )
            .buckets(DURATION_BUCKETS.to_vec()),
            &["method", "route"],
        )
        .expect("static metric definition");
        let ws_connections = IntGaugeVec::new(
            Opts::new("libredev_ws_connections", "Live WebSocket/SSE connections"),
            &["route"],
        )
        .expect("static metric definition");
        for collector in [
            Box::new(requests.clone()) as Box<dyn prometheus::core::Collector>,
            Box::new(duration.clone()),
            Box::new(ws_connections.clone()),
        ] {
            registry
                .register(collector)
                .expect("collectors register once per registry");
        }
        let metrics = Self {
            registry,
            requests,
            duration,
            ws_connections,
        };
        // The WS gauge reads 0 before any connection registers.
        metrics.ws_connections.with_label_values(&[""]).set(0);
        metrics
    }
}

impl Metrics {
    /// The underlying registry (for tests and future collectors).
    #[must_use]
    pub fn registry(&self) -> &Registry {
        &self.registry
    }

    /// Live-connection gauge for a route. Connection guards hold the route
    /// label while sockets are open.
    #[must_use]
    pub fn ws_connections(&self, route: &str) -> prometheus::IntGauge {
        self.ws_connections.with_label_values(&[route])
    }

    /// Render the Prometheus text exposition.
    #[must_use]
    pub fn render(&self) -> String {
        let mut out = Vec::new();
        TextEncoder::new()
            .encode(&self.registry.gather(), &mut out)
            .unwrap_or_default();
        String::from_utf8(out).unwrap_or_default()
    }

    /// Cheap shared handle for [`crate::AppState`].
    #[must_use]
    pub fn into_handle(self) -> MetricsHandle {
        Arc::new(self)
    }
}

/// Metrics middleware: counts responses and observes duration, labeled by
/// the matched route template (never the raw URL, spec 17 section 2.3).
/// Requests that reach no route (fallback, 405) are labeled `unmatched`.
pub async fn http_metrics(
    axum::extract::State(state): axum::extract::State<crate::AppState>,
    request: Request,
    next: Next,
) -> Response {
    let method = request.method().to_string();
    let route = request
        .extensions()
        .get::<MatchedPath>()
        .map_or("unmatched", MatchedPath::as_str)
        .to_owned();
    let start = std::time::Instant::now();
    let response = next.run(request).await;
    let elapsed = start.elapsed().as_secs_f64();
    state
        .metrics
        .requests
        .with_label_values(&[&response.status().as_u16().to_string(), &method, &route])
        .inc();
    state
        .metrics
        .duration
        .with_label_values(&[&method, &route])
        .observe(elapsed);
    response
}

/// The dedicated metrics listener (spec 17 section 2.3): `/metrics` plus
/// `/healthz` for scrape-target liveness. Bind addresses come from
/// `deployment.prometheus_address` (loopback default, spec 22 section 3.9).
///
/// # Errors
///
/// Returns the [`std::io::Error`] when the listener cannot bind or serve.
pub async fn metrics_listener(addr: SocketAddr, metrics: MetricsHandle) -> std::io::Result<()> {
    let app = axum::Router::new()
        .route("/metrics", get(render_metrics))
        .route("/healthz", get(healthz_plain))
        .with_state(metrics);
    let listener = tokio::net::TcpListener::bind(addr).await?;
    axum::serve(listener, app).await
}

async fn render_metrics(
    axum::extract::State(metrics): axum::extract::State<MetricsHandle>,
) -> String {
    metrics.render()
}

async fn healthz_plain() -> &'static str {
    "OK"
}
