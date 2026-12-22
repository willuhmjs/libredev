//! Spec 17 operations acceptance suite (`cargo test -p libredev-server
//! operations`): liveness stays a constant body; `/readyz` answers from the
//! cache and walks fresh -> stale -> fresh under an injected clock with the
//! background prober doing the refreshing; `/api/v1/health` requires a
//! session and only ever emits the stable code inventory; every error keeps
//! the envelope shape and the request id; metric labels stay bounded to
//! templates and never carry a raw path; the F7 ops ports keep their
//! loopback defaults; and a shutdown signal flips `/readyz` to 503 before
//! any socket closes, with liveness held through the drain.

use std::{
    collections::BTreeSet,
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
};

use axum::{
    body::{Body, to_bytes},
    extract::Request,
    http::{StatusCode, header},
};
use libredev_common::shutdown::{Clock, FixedClock};
use libredev_db::{FreshDb, MigrateDirection, TestPg, bundled_migrations, migrate};
use libredev_server::{
    AppState, ServerOptions,
    authn::{
        AuthService, InMemoryAuthStore,
        passwords::{Argon2Params, PasswordHasher},
        store::{Amr, AuthMethod, AuthStore, Role},
        tokens::TokenHasher,
    },
    health::READINESS_TTL,
    metrics,
    router::{self, DRAINING_STATUS},
    shutdown::{ConnectionRegistry, NoopRegistry},
};
use serde_json::Value;
use tokio::{net::TcpListener, sync::Notify};
use tower::ServiceExt;

/// The stable health-code inventory (spec 17 section 2.2 code table, as
/// documented in the `health.rs` module docs). Nothing outside this set may
/// appear in a report.
const HEALTH_CODE_INVENTORY: [&str; 7] = [
    "LDB01", "LDB02", "LMESH01", "LMESH02", "LPD01", "LPD02", "LPD03",
];

const REQUEST_ID_HEADER: &str = "x-libredev-request-id";

/// A UUIDv7-shaped inbound id for the reuse check.
const KNOWN_REQUEST_ID: &str = "018f5d3a-6c9f-7a2e-8b1d-4c5e6f7a8b9c";

async fn wait_until_serving(addr: SocketAddr) {
    for _ in 0..250 {
        if tokio::net::TcpStream::connect(("127.0.0.1", addr.port()))
            .await
            .is_ok()
        {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("listener on {addr} never started serving");
}

async fn get_json(url: &str) -> (u16, Value) {
    let response = reqwest::get(url).await.expect("request");
    let status = response.status().as_u16();
    (status, response.json().await.expect("json body"))
}

async fn body_text(response: axum::response::Response) -> String {
    let bytes = to_bytes(response.into_body(), 1024 * 1024)
        .await
        .expect("body bytes");
    String::from_utf8(bytes.to_vec()).expect("utf-8 body")
}

/// A migrated, empty Postgres for the served-router tests; `None` when the
/// shared skip policy classifies Postgres as unavailable.
async fn migrated_pool(tag: &str) -> Option<(TestPg, FreshDb, sqlx::PgPool)> {
    let Some(pg) = TestPg::start_or_skip()
        .await
        .expect("classify test Postgres availability")
    else {
        eprintln!("SKIP operations_pg: Postgres is unavailable");
        return None;
    };
    let fresh = pg.fresh_db(tag).await.expect("fresh database");
    let pool = fresh.pool().await.expect("database pool");
    let migrations = bundled_migrations().expect("load migrations");
    let outcome = migrate(&pool, &migrations, MigrateDirection::Up)
        .await
        .expect("migrate");
    assert_eq!(outcome.applied.len(), migrations.len());
    // The TestPg handle owns the container: returning it keeps Postgres
    // alive for the caller's lifetime (drop would reap it mid-test).
    Some((pg, fresh, pool))
}

// ---------------------------------------------------------------------------
// Liveness, buildinfo, and the envelope/request-id contract.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn operations_healthz_buildinfo_and_envelope_stay_on_contract() {
    let config = libredev_config::Deployment {
        access_url: Some(url::Url::parse("http://operations.test/").expect("access url")),
        ..libredev_config::Deployment::default()
    };
    let state = AppState::new(config);
    let app = router::base_router(state);

    // /healthz: constant liveness body, no auth.
    let response = app
        .clone()
        .oneshot(
            Request::get("http://localhost/healthz")
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("router serves");
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(body_text(response).await, "OK");

    // /api/v1/buildinfo: the canonical build identity, enriched with the
    // configured access URL, zero outbound calls (spec 17 section 2.8).
    let response = app
        .clone()
        .oneshot(
            Request::get("http://localhost/api/v1/buildinfo")
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("router serves");
    assert_eq!(response.status(), StatusCode::OK);
    let build: Value = serde_json::from_str(&body_text(response).await).expect("buildinfo json");
    assert_eq!(build["version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(build["external_url"], "http://operations.test/");
    assert_eq!(build["agent_api_version"], "1");
    assert_eq!(build["provisioner_api_version"], "1");
    assert!(build["commit"].is_null() || build["commit"].is_string());
    assert!(build["build_time"].is_null() || build["build_time"].is_string());
    assert!(build["dirty"].is_boolean());

    // Without an access URL the listening address answers in its place.
    let fallback_state = AppState::new(libredev_config::Deployment::default());
    let expected = format!("http://{}", fallback_state.config.http_address);
    let response = router::base_router(fallback_state)
        .oneshot(
            Request::get("http://localhost/api/v1/buildinfo")
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("router serves");
    assert_eq!(response.status(), StatusCode::OK);
    let build: Value = serde_json::from_str(&body_text(response).await).expect("buildinfo json");
    assert_eq!(build["external_url"], expected);

    // Unmatched path: the fixed existence-hiding 404 envelope, stamped with
    // a minted request id that matches the echoed header.
    let response = app
        .clone()
        .oneshot(
            Request::get("http://localhost/api/v1/rawcanary-404-probe")
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("router serves");
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    let echoed = response
        .headers()
        .get(REQUEST_ID_HEADER)
        .expect("request id header")
        .to_str()
        .expect("header str")
        .to_owned();
    let envelope: Value = serde_json::from_str(&body_text(response).await).expect("envelope json");
    assert_eq!(envelope["code"], "NOT_FOUND");
    assert_eq!(
        envelope["message"],
        libredev_types::ApiError::NOT_FOUND_MESSAGE,
        "404 bodies hide existence with a fixed message"
    );
    assert_eq!(envelope["request_id"], echoed);
    uuid::Uuid::parse_str(&echoed).expect("request id is a uuid");
    assert_ne!(echoed, KNOWN_REQUEST_ID, "a fresh id was minted here");

    // An inbound UUID is reused for the header and the envelope alike.
    let response = app
        .oneshot(
            Request::get("http://localhost/api/v1/rawcanary-404-probe")
                .header(REQUEST_ID_HEADER, KNOWN_REQUEST_ID)
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("router serves");
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    assert_eq!(
        response.headers()[REQUEST_ID_HEADER]
            .to_str()
            .expect("header str"),
        KNOWN_REQUEST_ID
    );
    let envelope: Value = serde_json::from_str(&body_text(response).await).expect("envelope json");
    assert_eq!(envelope["request_id"], KNOWN_REQUEST_ID);
}

// ---------------------------------------------------------------------------
// Metric label bounds (spec 17 section 2.3).
// ---------------------------------------------------------------------------

/// Every `route="..."` label value in the exposition.
fn route_labels(exposition: &str) -> BTreeSet<String> {
    let mut labels = BTreeSet::new();
    for line in exposition.lines() {
        let mut cursor = 0_usize;
        while let Some(found) = line[cursor..].find("route=\"") {
            let start = cursor + found + "route=\"".len();
            let end = line[start..]
                .find('"')
                .map(|offset| start + offset)
                .expect("terminated route label");
            labels.insert(line[start..end].to_owned());
            cursor = end;
        }
    }
    labels
}

#[tokio::test]
async fn operations_metric_labels_are_bounded_and_never_raw_paths() {
    let state = AppState::new(libredev_config::Deployment::default());
    let app = router::base_router(state.clone());
    for path in [
        "/healthz",
        "/api/v1/buildinfo",
        "/api/v1/workspaces/rawcanary-9e3f-not-a-uuid",
        "/api/v1/templates/anything/versions/rawcanary-deep-path",
        "/totally-unmatched-garbage-9e3f",
    ] {
        let response = app
            .clone()
            .oneshot(
                Request::get(format!("http://localhost{path}"))
                    .body(Body::empty())
                    .expect("request"),
            )
            .await
            .expect("router serves");
        drop(response);
    }

    let exposition = state.metrics.render();
    assert!(
        exposition.contains("libredev_http_requests_total{"),
        "counted series missing: {exposition}"
    );
    let routes = route_labels(&exposition);
    assert!(!routes.is_empty(), "no route labels were recorded");
    for route in &routes {
        assert!(
            route.is_empty() || route == "unmatched" || route.starts_with('/'),
            "route label must be a template path or the fixed marker: {route:?}"
        );
        assert!(
            !route.contains("rawcanary") && !route.contains("garbage"),
            "raw request path leaked into a metric label: {route:?}"
        );
    }
    // Cardinality is bounded by the mounted router surface, not by traffic.
    // 200 is far above the mounted route count and far below what raw
    // paths would produce over a run of requests.
    let distinct: Vec<&String> = routes.iter().filter(|route| !route.is_empty()).collect();
    assert!(
        distinct.len() <= 200,
        "route label cardinality {distinct:?} exceeds the bounded template surface"
    );
}

// ---------------------------------------------------------------------------
// F7 ops listener defaults.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn operations_f7_defaults_are_loopback_9120_health_and_9121_metrics() {
    let config = libredev_config::Deployment::default();
    assert_eq!(
        config.health.address.to_string(),
        "127.0.0.1:9120",
        "F7 fixes the health listener at loopback 9120"
    );
    assert_eq!(
        config.metrics.address.to_string(),
        "127.0.0.1:9121",
        "F7 fixes the metrics listener at loopback 9121"
    );
    assert_eq!(config.http_address.port(), 3001, "API plane stays on 3001");
    assert!(
        !config.metrics.enable,
        "the metrics listener is opt-in (spec 17 section 2.3)"
    );
    // The loopback defaults pass the bind guard auth-free, and the
    // high-cardinality collectors stay opt-in.
    metrics::guard_ops_bind("health", config.health.address, None).expect("F7 health bind");
    metrics::guard_ops_bind("metrics", config.metrics.address, None).expect("F7 metrics bind");
    assert!(!config.metrics.collect_db_queries);
    assert!(!config.metrics.collect_agent_stats);
    assert!(!config.metrics.collect_workspace_stats);
    let listener = metrics::bind_ops_listener("health", "127.0.0.1:0".parse().expect("addr"), None)
        .await
        .expect("loopback ops bind");
    drop(listener);
}

// ---------------------------------------------------------------------------
// Cached /readyz with an injected clock (fresh -> stale -> fresh).
// ---------------------------------------------------------------------------

#[tokio::test]
async fn operations_readyz_cache_walks_fresh_stale_fresh_with_a_real_pool() {
    let Some((_pg, fresh, pool)) = migrated_pool("operations_readyz_cache").await else {
        return;
    };
    let clock = Arc::new(FixedClock::new(Duration::from_secs(0)));
    let state = AppState::with_options(
        libredev_config::Deployment::default(),
        ServerOptions::default(),
        Some(pool.clone()),
        Arc::new(NoopRegistry),
    )
    .with_readiness_clock(Arc::clone(&clock) as Arc<dyn Clock>);

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind listener");
    let addr = listener.local_addr().expect("listener addr");
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(libredev_server::serve_with_graceful_shutdown(
        state,
        listener,
        async move {
            stop_rx.await.ok();
        },
    ));
    wait_until_serving(addr).await;
    let readyz = format!("http://{addr}/readyz");

    // Fresh: the initial probe published a success before serving began.
    let response = reqwest::get(&readyz).await.expect("readyz");
    let status = response.status().as_u16();
    let body = response.text().await.expect("body");
    assert_eq!(status, 200, "pool answers the probe: {body}");
    assert_eq!(body, "OK");

    // Stale: jump the injected clock past the cache TTL. The pool is still
    // healthy; only freshness expired, and the cache must not lie about it.
    let _ = clock.advance(READINESS_TTL + Duration::from_secs(1));
    let (status, envelope) = get_json(&readyz).await;
    assert_eq!(status, 503, "a stale verdict must not pass as ready");
    assert_eq!(envelope["code"], "UNAVAILABLE");
    assert!(
        envelope["message"]
            .as_str()
            .is_some_and(|message| message.contains("stale")),
        "stale reason expected: {envelope}"
    );

    // Fresh again: the background prober republishes on its own interval;
    // nothing in the test writes to the cache.
    let mut revived = false;
    for _ in 0..100 {
        tokio::time::sleep(Duration::from_millis(100)).await;
        let response = reqwest::get(&readyz).await.expect("readyz");
        if response.status().as_u16() == 200 {
            assert_eq!(response.text().await.expect("body"), "OK");
            revived = true;
            break;
        }
    }
    assert!(
        revived,
        "the background prober must restore readiness by itself"
    );

    stop_tx.send(()).expect("stop");
    server.await.expect("join").expect("clean serve exit");
    pool.close().await;
    fresh.destroy().await.expect("destroy fresh database");
}

// ---------------------------------------------------------------------------
// Authenticated /api/v1/health with the stable code inventory.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn operations_health_report_requires_session_and_keeps_stable_codes() {
    let Some((_pg, fresh, pool)) = migrated_pool("operations_health_codes").await else {
        return;
    };
    let config = libredev_config::Deployment::default();
    let store = Arc::new(InMemoryAuthStore::new());
    let auth = AuthService::with_hashers(
        store.clone(),
        &config,
        PasswordHasher::new(Argon2Params::test_default()),
        TokenHasher::test_default(),
    );
    let user = store
        .create_user("ada@example.com", "ada", "not-a-password-hash", Role::Owner)
        .await
        .expect("create user");
    let issued = auth
        .issue_session(&user, AuthMethod::Password, Amr::PWD, false)
        .await
        .expect("issue session");

    let mut state = AppState::new(config).with_auth(auth);
    state.db = Some(pool.clone());
    let app = router::base_router(state);

    // No session: 401 with the envelope and the request id stamped.
    let response = app
        .clone()
        .oneshot(
            Request::get("http://localhost/api/v1/health")
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("router serves");
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let echoed = response
        .headers()
        .get(REQUEST_ID_HEADER)
        .expect("request id header")
        .to_str()
        .expect("header str")
        .to_owned();
    let envelope: Value = serde_json::from_str(&body_text(response).await).expect("envelope json");
    assert_eq!(envelope["code"], "UNAUTHENTICATED");
    assert_eq!(envelope["request_id"], echoed);
    uuid::Uuid::parse_str(&echoed).expect("stamped request id is a uuid");

    // With a session: the sectioned report, stable codes only.
    let response = app
        .oneshot(
            Request::get("http://localhost/api/v1/health")
                .header(header::AUTHORIZATION, format!("Bearer {}", issued.token))
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("router serves");
    assert_eq!(response.status(), StatusCode::OK);
    let report: Value = serde_json::from_str(&body_text(response).await).expect("report json");
    let keys = report
        .as_object()
        .expect("report object")
        .keys()
        .map(String::as_str)
        .collect::<BTreeSet<_>>();
    assert_eq!(
        keys,
        BTreeSet::from(["time", "severity", "server_version", "sections"])
    );
    assert_eq!(report["server_version"], env!("CARGO_PKG_VERSION"));

    let sections = report["sections"].as_array().expect("sections array");
    let names = sections
        .iter()
        .map(|section| section["section"].as_str().expect("section name"))
        .collect::<BTreeSet<_>>();
    assert_eq!(
        names,
        BTreeSet::from(["database", "provisioners", "realtime"]),
        "the main router reports the sections it actually probes"
    );

    let mut worst = 0_u8;
    for section in sections {
        let severity = section["severity"].as_str().expect("severity");
        worst = worst.max(match severity {
            "ok" => 0,
            "warning" => 1,
            "error" => 2,
            _ => 3,
        });
        for warning in section["warnings"].as_array().expect("warnings array") {
            let code = warning["code"].as_str().expect("code");
            assert!(
                HEALTH_CODE_INVENTORY.contains(&code),
                "unpublished health code on the wire: {code}"
            );
            assert!(warning["message"].is_string(), "message per code");
        }
    }
    assert_eq!(
        report["severity"],
        ["ok", "warning", "error", "unknown"][usize::from(worst.min(3))],
        "declared severity is the worst section"
    );
    let database = &sections[0];
    assert_eq!(database["section"], "database");
    assert_eq!(database["reachable"], true, "the live pool is reachable");
    let provisioners = &sections[1];
    assert_eq!(provisioners["section"], "provisioners");
    assert_eq!(
        provisioners["warnings"][0]["code"], "LPD01",
        "a fresh database has never seen a provisioner daemon: {provisioners}"
    );

    pool.close().await;
    fresh.destroy().await.expect("destroy fresh database");
}

// ---------------------------------------------------------------------------
// Shutdown ordering: readiness flips before anything closes; liveness holds.
// ---------------------------------------------------------------------------

/// Registry that keeps one connection alive until the drain closes sockets,
/// making the close step observable from the test.
struct HoldingRegistry {
    closed: AtomicBool,
    forced: AtomicBool,
    live: AtomicUsize,
    idle: Notify,
}

impl HoldingRegistry {
    fn holding() -> Arc<Self> {
        Arc::new(Self {
            closed: AtomicBool::new(false),
            forced: AtomicBool::new(false),
            live: AtomicUsize::new(1),
            idle: Notify::new(),
        })
    }
}

#[async_trait::async_trait]
impl ConnectionRegistry for HoldingRegistry {
    fn close_all(&self) {
        self.closed.store(true, Ordering::Relaxed);
        self.live.store(0, Ordering::Relaxed);
        self.idle.notify_waiters();
    }
    fn force_close(&self) {
        self.forced.store(true, Ordering::Relaxed);
        self.live.store(0, Ordering::Relaxed);
        self.idle.notify_waiters();
    }
    fn live(&self) -> usize {
        self.live.load(Ordering::Relaxed)
    }
    async fn wait_idle(&self) {
        loop {
            let notified = self.idle.notified();
            if self.live() == 0 {
                return;
            }
            notified.await;
        }
    }
}

#[tokio::test]
async fn operations_shutdown_flips_readyz_first_and_keeps_healthz_alive_through_drain() {
    let Some((_pg, fresh, pool)) = migrated_pool("operations_drain_order").await else {
        return;
    };
    let registry = HoldingRegistry::holding();
    let options = ServerOptions {
        ws_drain_grace: Duration::from_secs(2),
        shutdown_timeout: Duration::from_secs(5),
        ..ServerOptions::default()
    };
    let state = AppState::with_options(
        libredev_config::Deployment::default(),
        options,
        Some(pool.clone()),
        registry.clone() as Arc<dyn ConnectionRegistry>,
    );

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind listener");
    let addr = listener.local_addr().expect("listener addr");
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(libredev_server::serve_with_graceful_shutdown(
        state,
        listener,
        async move {
            stop_rx.await.ok();
        },
    ));
    wait_until_serving(addr).await;

    // Serving: readiness green, registry untouched.
    let response = reqwest::get(format!("http://{addr}/readyz"))
        .await
        .expect("readyz");
    let status = response.status().as_u16();
    let body = response.text().await.expect("body");
    assert_eq!(status, 200, "pool answers the probe: {body}");
    assert!(!registry.closed.load(Ordering::Relaxed));

    // Signal: `/readyz` must go 503 and stay 503 (the drain flag is
    // monotonic), `/healthz` keeps answering until the process exits, and
    // the first 503 must precede any socket close. The work window is two
    // seconds, so the polls below land squarely inside the drain.
    //
    // Sampling contract: a refused or timed-out connect is the loop's
    // terminal observation (serve closed the listener), never a failure,
    // so a stalled request can never land between the two probes of one
    // iteration and read a torn pair. Liveness GETs run first: while the
    // listener answers, healthz must be green on every iteration.
    stop_tx.send(()).expect("stop signal");
    let prober = reqwest::Client::builder()
        .timeout(Duration::from_millis(500))
        .build()
        .expect("poll client");
    let mut saw_not_ready = false;
    for _ in 0..40 {
        // Observe liveness first, then readiness; both must succeed while
        // the listener answers. Either probe erroring means the listener
        // is gone (serve returned) — terminal, and only tolerated once
        // the readiness flip has been seen.
        let healthz = prober.get(format!("http://{addr}/healthz")).send().await;
        let readyz = prober.get(format!("http://{addr}/readyz")).send().await;
        match (healthz, readyz) {
            (Ok(healthz), Ok(readyz)) => {
                assert_eq!(healthz.status(), StatusCode::OK);
                assert_eq!(healthz.text().await.expect("healthz body"), "OK");
                let status = readyz.status().as_u16();
                if status == DRAINING_STATUS.as_u16() {
                    if !saw_not_ready {
                        saw_not_ready = true;
                        assert!(
                            !registry.closed.load(Ordering::Relaxed),
                            "readiness flips 503 before the registry closes anything"
                        );
                    }
                } else {
                    assert!(
                        !saw_not_ready,
                        "readiness regressed to {status} after flipping 503"
                    );
                }
            }
            (healthz, readyz) => {
                // A refused connect is the listener closing (serve
                // returned): terminal, and the flip must already have
                // been observed. Timeouts alone are stalls under load,
                // not closes — keep polling, but still read whatever
                // answer did arrive.
                let refused = healthz.as_ref().is_err_and(reqwest::Error::is_connect)
                    || readyz.as_ref().is_err_and(reqwest::Error::is_connect);
                if let Ok(healthz) = healthz {
                    assert_eq!(healthz.status(), StatusCode::OK);
                }
                if let Ok(readyz) = readyz
                    && readyz.status().as_u16() == DRAINING_STATUS.as_u16()
                    && !saw_not_ready
                {
                    saw_not_ready = true;
                    assert!(
                        !registry.closed.load(Ordering::Relaxed),
                        "readiness flips 503 before the registry closes anything"
                    );
                }
                if refused {
                    assert!(
                        saw_not_ready,
                        "listener closed before the readiness flip was observed"
                    );
                    break;
                }
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(saw_not_ready, "the drain signal must flip /readyz");

    server.await.expect("join").expect("clean serve exit");
    assert!(
        registry.closed.load(Ordering::Relaxed),
        "the drain closes sockets on the way out"
    );
    assert!(
        !registry.forced.load(Ordering::Relaxed),
        "connections acknowledged the going-away close; no force needed"
    );
    assert!(
        reqwest::get(format!("http://{addr}/healthz"))
            .await
            .is_err(),
        "the listener is closed once serve returns"
    );

    pool.close().await;
    fresh.destroy().await.expect("destroy fresh database");
}
