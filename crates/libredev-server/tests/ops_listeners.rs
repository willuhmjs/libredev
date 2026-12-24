//! Ops listener contracts (spec 17 sections 2.2/2.3, decision F7):
//! the unauthenticated probe listener on the health port emits exactly the
//! report the CLI `server healthcheck` verb parses; the metrics listener
//! appears only when enabled; non-loopback binds refuse to run auth-free.

use std::{collections::BTreeSet, net::SocketAddr, sync::Arc, time::Duration};

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Request, StatusCode, header},
};
use libredev_db::TestPg;
use libredev_server::{
    AppState,
    authn::{
        AuthService, InMemoryAuthStore,
        passwords::{Argon2Params, PasswordHasher},
        store::{Amr, AuthMethod, AuthStore, Role},
        tokens::TokenHasher,
    },
    health::{UnwiredMesh, serve_health_listener},
    metrics::{self, OpsError, OpsListenerSpec, OpsStop},
    middleware::Metrics,
    router,
    shutdown::DrainState,
};
use serde_json::Value;
use tokio::net::{TcpListener, TcpStream};
use tower::ServiceExt;

/// Mirrors the bail set of libredev-cli's `server_healthcheck` /
/// `assess_healthcheck` (`crates/libredev-cli/src/lib.rs`): a report that
/// passes this passes the CLI's parser and severity check.
fn assess_like_cli(report: &Value) -> Result<(), String> {
    fn rank(severity: &str) -> u8 {
        match severity {
            "ok" => 0,
            "warning" => 1,
            "error" => 2,
            "unknown" => 3,
            _ => 4,
        }
    }
    let time = report
        .get("time")
        .and_then(Value::as_str)
        .ok_or("time must be a string")?;
    chrono::DateTime::parse_from_rfc3339(time)
        .map_err(|error| format!("time is not RFC 3339: {error}"))?;
    let declared = report
        .get("severity")
        .and_then(Value::as_str)
        .ok_or("severity must be a string")?;
    if rank(declared) > 3 {
        return Err(format!("unparsable top-level severity {declared:?}"));
    }
    report
        .get("server_version")
        .and_then(Value::as_str)
        .ok_or("server_version must be a string")?;
    let sections = report
        .get("sections")
        .and_then(Value::as_array)
        .ok_or("sections must be an array")?;
    let mut worst = 0;
    let mut database_seen = false;
    for section in sections {
        let name = section
            .get("section")
            .and_then(Value::as_str)
            .ok_or("section name must be a string")?;
        let severity = section
            .get("severity")
            .and_then(Value::as_str)
            .ok_or("section severity must be a string")?;
        if name == "database" {
            if database_seen {
                return Err("duplicate database section".to_owned());
            }
            database_seen = true;
            section
                .get("reachable")
                .and_then(Value::as_bool)
                .ok_or("database reachable must be boolean")?;
        }
        let has_error = matches!(section.get("error"), Some(Value::String(_)));
        let warnings: &[Value] = section
            .get("warnings")
            .and_then(Value::as_array)
            .map_or(&[][..], Vec::as_slice);
        for warning in warnings {
            warning
                .get("code")
                .and_then(Value::as_str)
                .ok_or("warning code must be a string")?;
            if warning.get("message").and_then(Value::as_str).is_none() {
                return Err("warning message must be a string".to_owned());
            }
        }
        if severity == "ok" && (has_error || !warnings.is_empty()) {
            return Err(format!(
                "{name} section is ok but contains errors or warnings"
            ));
        }
        worst = worst.max(rank(severity));
    }
    if !database_seen {
        return Err("missing database section".to_owned());
    }
    if rank(declared) != worst {
        return Err("declared severity does not match its sections".to_owned());
    }
    Ok(())
}

/// A loopback port that is free right now (the caller binds it next).
async fn reserved_loopback_port() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("reserve a free port");
    let addr = listener.local_addr().expect("reserved addr");
    drop(listener);
    addr
}

async fn wait_until_serving(addr: SocketAddr) {
    for _ in 0..250 {
        if TcpStream::connect(("127.0.0.1", addr.port())).await.is_ok() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("listener on {addr} never started serving");
}

async fn get_json(url: String) -> (u16, Value) {
    let response = reqwest::get(url).await.expect("request");
    let status = response.status().as_u16();
    (status, response.json().await.expect("json body"))
}

#[tokio::test]
async fn health_listener_serves_the_cli_healthcheck_contract_without_a_session() {
    let state = AppState::new(libredev_config::Deployment::default());
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind health listener");
    let addr = listener.local_addr().expect("local addr");
    let stop = OpsStop::new();
    let server = tokio::spawn(serve_health_listener(
        listener,
        state.db.clone(),
        state.drain.clone(),
        state.mesh.clone(),
        None,
        None,
        None,
        state.config.health.clone(),
        stop.subscribe(),
    ));
    wait_until_serving(addr).await;

    // Unauthenticated sectioned report: exact shape + CLI acceptance.
    let (status, body) = get_json(format!("http://{addr}/api/v1/health")).await;
    assert_eq!(status, 200, "the ops listener needs no session: {body}");
    let keys = body
        .as_object()
        .expect("report object")
        .keys()
        .map(String::as_str)
        .collect::<BTreeSet<_>>();
    assert_eq!(
        keys,
        BTreeSet::from(["time", "severity", "server_version", "sections"])
    );
    assert_eq!(body["server_version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(body["severity"], "error", "no pool is configured");
    let database = &body["sections"][0];
    assert_eq!(database["section"], "database");
    assert_eq!(database["reachable"], false);
    assert_eq!(database["warnings"][0]["code"], "LDB01");
    assert_eq!(database["latency_ms"], Value::Null);
    assert_eq!(database["threshold_ms"], 15);
    assess_like_cli(&body).expect("the CLI must accept the ops listener report");

    // /healthz alias and the DB-ping /readyz variant.
    let healthz = reqwest::get(format!("http://{addr}/healthz"))
        .await
        .expect("healthz");
    assert_eq!(healthz.status().as_u16(), 200);
    assert_eq!(
        healthz.text().await.expect("healthz body"),
        "OK",
        "same constant body as the main router"
    );
    let (status, envelope) = get_json(format!("http://{addr}/readyz")).await;
    assert_eq!(status, 503, "no pool configured");
    assert_eq!(envelope["code"], "UNAVAILABLE");

    // Graceful stop closes both, and the port is gone afterwards.
    stop.stop();
    server.await.expect("join").expect("clean exit");
    assert!(
        reqwest::get(format!("http://{addr}/healthz"))
            .await
            .is_err(),
        "the port must close after stop"
    );
}

#[tokio::test]
async fn ops_listener_report_equals_the_authenticated_route_report() {
    // Fixture shape copied from tests/health.rs (real auth service).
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
    let state = AppState::new(config);

    let app = Router::new()
        .nest("/api/v1", router::api_router_with_auth(&state, auth))
        .with_state(state.clone());
    let request = Request::builder()
        .uri("/api/v1/health")
        .header(header::AUTHORIZATION, format!("Bearer {}", issued.token))
        .body(Body::empty())
        .expect("request");
    let authenticated = app.oneshot(request).await.expect("authenticated response");
    assert_eq!(authenticated.status(), StatusCode::OK);
    let mut authenticated_body: Value = serde_json::from_slice(
        &to_bytes(authenticated.into_body(), 1024 * 1024)
            .await
            .expect("body bytes"),
    )
    .expect("report json");

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind health listener");
    let addr = listener.local_addr().expect("local addr");
    let stop = OpsStop::new();
    let server = tokio::spawn(serve_health_listener(
        listener,
        state.db.clone(),
        state.drain.clone(),
        state.mesh.clone(),
        Some(state.realtime.clone()),
        None,
        None,
        state.config.health.clone(),
        stop.subscribe(),
    ));
    wait_until_serving(addr).await;
    let (status, mut listener_body) = get_json(format!("http://{addr}/api/v1/health")).await;
    assert_eq!(status, 200);
    stop.stop();
    server.await.expect("join").expect("clean exit");

    // Same constructor, same serializer: identical modulo the wall-clock
    // stamp. Assess on the live body first, exactly as the CLI would.
    assess_like_cli(&listener_body).expect("the CLI must accept the listener report");
    authenticated_body["time"] = Value::Null;
    listener_body["time"] = Value::Null;
    assert_eq!(
        authenticated_body, listener_body,
        "the ops listener must emit exactly the report the CLI parses"
    );
}

#[tokio::test]
async fn readyz_variant_pings_the_real_pool_and_follows_the_drain_flag() {
    let pg = TestPg::start()
        .await
        .expect("start a real PostgreSQL container for the ops health integration test");
    let database = pg.fresh_db("ops-health").await.expect("fresh database");
    let pool = database.pool().await.expect("database pool");
    let drain = DrainState::new();
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind health listener");
    let addr = listener.local_addr().expect("local addr");
    let stop = OpsStop::new();
    let server = tokio::spawn(serve_health_listener(
        listener,
        Some(pool.clone()),
        drain.clone(),
        Arc::new(UnwiredMesh),
        None,
        None,
        None,
        libredev_config::HealthConfig::default(),
        stop.subscribe(),
    ));
    wait_until_serving(addr).await;

    let ready = reqwest::get(format!("http://{addr}/readyz"))
        .await
        .expect("readyz");
    assert_eq!(ready.status().as_u16(), 200, "pool answers the ping");
    assert_eq!(ready.text().await.expect("readyz body"), "OK");

    let (status, report) = get_json(format!("http://{addr}/api/v1/health")).await;
    assert_eq!(status, 200);
    let database_report = &report["sections"][0];
    assert_eq!(database_report["reachable"], true);
    assert!(
        database_report["severity"] == "ok" || database_report["severity"] == "warning",
        "database ping failed: {database_report}"
    );
    assess_like_cli(&report).expect("the CLI must accept the live report");

    drain.mark_draining();
    let (status, envelope) = get_json(format!("http://{addr}/readyz")).await;
    assert_eq!(status, 503, "readiness flips at the first drain signal");
    assert_eq!(envelope["code"], "UNAVAILABLE");
    let healthz = reqwest::get(format!("http://{addr}/healthz"))
        .await
        .expect("healthz while draining");
    assert_eq!(
        healthz.status().as_u16(),
        200,
        "liveness stays green while draining"
    );

    stop.stop();
    server.await.expect("join").expect("clean exit");
    pool.close().await;
    database.destroy().await.expect("destroy fresh database");
}

#[tokio::test]
async fn metrics_listener_binds_nothing_when_disabled() {
    let health_addr = reserved_loopback_port().await;
    let metrics_addr = reserved_loopback_port().await;
    let state = AppState::new(libredev_config::Deployment::default());
    let stop = OpsStop::new();
    let running = tokio::spawn(metrics::serve_ops_listeners(
        state,
        OpsListenerSpec {
            name: "health",
            addr: health_addr,
            token: None,
        },
        None,
        stop.clone(),
    ));
    wait_until_serving(health_addr).await;
    assert!(
        TcpStream::connect(metrics_addr).await.is_err(),
        "the metrics port must stay closed without metrics-enable"
    );
    stop.stop();
    running.await.expect("join").expect("clean exit");
}

#[tokio::test]
async fn metrics_listener_serves_process_and_http_families_when_enabled() {
    let state = AppState::new(libredev_config::Deployment::default());

    // Drive one request through the real middleware chain so the shared
    // registry holds a counted series (the facade the listener exposes).
    let main = router::base_router(state.clone());
    let response = main
        .oneshot(
            Request::get("http://localhost/healthz")
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("main router serves");
    assert_eq!(response.status(), StatusCode::OK);

    let health_addr = reserved_loopback_port().await;
    let metrics_addr = reserved_loopback_port().await;
    let stop = OpsStop::new();
    let running = tokio::spawn(metrics::serve_ops_listeners(
        state,
        OpsListenerSpec {
            name: "health",
            addr: health_addr,
            token: None,
        },
        Some(OpsListenerSpec {
            name: "metrics",
            addr: metrics_addr,
            token: None,
        }),
        stop.clone(),
    ));
    wait_until_serving(metrics_addr).await;

    let scrape = reqwest::get(format!("http://{metrics_addr}/metrics"))
        .await
        .expect("scrape");
    assert_eq!(scrape.status().as_u16(), 200);
    assert!(
        scrape.headers()[header::CONTENT_TYPE]
            .to_str()
            .expect("content type")
            .starts_with("text/plain")
    );
    let exposition = scrape.text().await.expect("exposition body");
    assert!(
        exposition.contains("libredev_build_info{"),
        "build info missing: {exposition}"
    );
    assert!(
        exposition.contains("libredev_http_requests_total{"),
        "http counter from the facade missing: {exposition}"
    );
    assert!(
        exposition.contains("libredev_http_request_duration_seconds_bucket{"),
        "duration histogram from the facade missing: {exposition}"
    );
    let started_at = exposition_value(&exposition, "libredev_process_start_time_seconds");
    assert!(
        started_at > 1_700_000_000.0,
        "start time must be a unix stamp: {started_at}"
    );
    let uptime = exposition_value(&exposition, "libredev_process_uptime_seconds");
    assert!(uptime >= 0.0, "uptime must be non-negative: {uptime}");

    stop.stop();
    running.await.expect("join").expect("clean exit");
    assert!(
        TcpStream::connect(metrics_addr).await.is_err(),
        "both ops listeners must close on stop"
    );
}

/// The value of an unlabeled exposition line, e.g. `name 1.5`.
fn exposition_value(exposition: &str, family: &str) -> f64 {
    let prefix = format!("{family} ");
    exposition
        .lines()
        .find_map(|line| line.strip_prefix(&prefix))
        .unwrap_or_else(|| panic!("{family} missing from exposition"))
        .trim()
        .parse()
        .expect("numeric gauge value")
}

#[tokio::test]
async fn public_binds_refuse_auth_free_and_honor_bearer_tokens() {
    let wildcard: SocketAddr = "0.0.0.0:0".parse().expect("wildcard v4");
    let wildcard6: SocketAddr = "[::]:0".parse().expect("wildcard v6");
    assert!(!metrics::is_loopback(wildcard), "wildcard is not loopback");
    assert!(!metrics::is_loopback(wildcard6));
    assert!(metrics::is_loopback(
        "127.0.0.1:9120".parse().expect("v4 loopback")
    ));
    assert!(metrics::is_loopback(
        "[::1]:9120".parse().expect("v6 loopback")
    ));

    for name in ["health", "metrics"] {
        for public in [wildcard, wildcard6] {
            let error = metrics::bind_ops_listener(name, public, None)
                .await
                .expect_err("auth-free public binds must refuse");
            assert!(
                matches!(error, OpsError::PublicBind { .. }),
                "{name} on {public}: {error}"
            );
        }
        assert!(
            metrics::bind_ops_listener(name, "127.0.0.1:0".parse().expect("loopback"), None)
                .await
                .is_ok(),
            "the loopback default must always bind"
        );
    }

    // A token turns the public bind on, and every report read must present it.
    let token: Arc<str> = Arc::from("scrape-token");
    let metrics_socket = metrics::bind_ops_listener("metrics", wildcard, Some(&token))
        .await
        .expect("tokened public bind");
    let metrics_addr = metrics_socket.local_addr().expect("local addr");
    let health_socket = metrics::bind_ops_listener("health", wildcard, Some(&token))
        .await
        .expect("tokened public health bind");
    let health_addr = health_socket.local_addr().expect("local addr");

    let stop = OpsStop::new();
    let metrics_server = tokio::spawn(metrics::serve_metrics(
        metrics_socket,
        Metrics::default().into_handle(),
        Some(Arc::clone(&token)),
        stop.subscribe(),
    ));
    let state = AppState::new(libredev_config::Deployment::default());
    let health_server = tokio::spawn(serve_health_listener(
        health_socket,
        state.db.clone(),
        state.drain.clone(),
        state.mesh.clone(),
        None,
        None,
        Some(Arc::clone(&token)),
        libredev_config::HealthConfig::default(),
        stop.subscribe(),
    ));
    wait_until_serving(metrics_addr).await;
    wait_until_serving(health_addr).await;

    let metrics_url = format!("http://127.0.0.1:{}/metrics", metrics_addr.port());
    let (status, envelope) = get_json(metrics_url.clone()).await;
    assert_eq!(status, 401, "public metrics must not answer auth-free");
    assert_eq!(envelope["code"], "UNAUTHENTICATED");
    let authorized = reqwest::Client::new()
        .get(metrics_url.as_str())
        .bearer_auth("scrape-token")
        .send()
        .await
        .expect("authorized scrape");
    assert_eq!(authorized.status().as_u16(), 200);
    let healthz_on_public =
        reqwest::get(format!("http://127.0.0.1:{}/healthz", metrics_addr.port()))
            .await
            .expect("scrape-target healthz");
    assert_eq!(
        healthz_on_public.status().as_u16(),
        200,
        "scrape-target /healthz stays open even with a token"
    );

    let health_url = format!("http://127.0.0.1:{}/api/v1/health", health_addr.port());
    let (status, _) = get_json(health_url.clone()).await;
    assert_eq!(status, 401, "public reports must not answer auth-free");
    let report = reqwest::Client::new()
        .get(health_url.as_str())
        .bearer_auth("scrape-token")
        .send()
        .await
        .expect("authorized report")
        .json::<Value>()
        .await
        .expect("report json");
    assess_like_cli(&report).expect("the CLI must accept a tokened listener report");
    let (status, _) = get_json(format!("http://127.0.0.1:{}/readyz", health_addr.port())).await;
    assert_eq!(
        status, 503,
        "/readyz stays probe-accessible (no credentials in k8s httpGet)"
    );

    stop.stop();
    metrics_server.await.expect("join").expect("metrics exit");
    health_server.await.expect("join").expect("health exit");
}
