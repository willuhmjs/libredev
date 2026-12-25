//! Executor-side coverage for the devcontainer control plane (spec 38
//! sections 4, 9, and 12) against real Postgres: the bootstrap credential's
//! authenticate-hello-consume upgrade, the LDC05 reservation of the
//! `devcontainer` log source from the agent API, and the controller's
//! LDC01 frozen-management posture when the Docker daemon is unreachable.
//! Skips cleanly when no test Postgres is available.
//!
//! The Docker-facing branches (pull/create/exec) are exercised through the
//! transport-fake unit tests inside `devcontainers/docker.rs` and the
//! parser tests in `devcontainers/config.rs`; this file keeps to what needs
//! a database or the live agent router.

use std::sync::Arc;

use axum::{
    Router,
    body::Body,
    http::{Method, Request, StatusCode, header},
};
use libredev_agent_token::AgentToken;
use libredev_db::{FreshDb, MigrateDirection, TestPg, bundled_migrations, migrate};
use libredev_server::agents::{AgentService, EphemeralKeyRing};
use libredev_server::devcontainers::{DevcontainerExecutor, executor::DockerController, store};
use libredev_server::shutdown::NoopRegistry;
use libredev_server::{AppState, ServerOptions, agents};
use serde_json::json;
use sqlx::{PgPool, Row};
use tower::ServiceExt;
use uuid::Uuid;

struct Fixture {
    // Keeps the backing Postgres alive for the whole test.
    _pg: TestPg,
    _db: FreshDb,
    pool: PgPool,
    app: Router,
    service: Arc<AgentService>,
    child_agent: Uuid,
    devcontainer: Uuid,
}

/// Seeds `organization -> user -> template -> version -> import job ->
/// workspace -> build -> resource -> parent agent -> child agent` plus the
/// child's `workspace_devcontainers` row, and mounts the agent control
/// router over the shared state.
async fn fixture(tag: &str) -> Option<Fixture> {
    let pg = match TestPg::start_or_skip().await {
        Ok(Some(pg)) => pg,
        Ok(None) => return None,
        Err(error) => panic!("postgres dependency failed: {error}"),
    };
    let db = pg.fresh_db(tag).await.expect("fresh database");
    let pool = db.pool().await.expect("pool");
    let migrations = bundled_migrations().expect("bundled migrations");
    migrate(&pool, &migrations, MigrateDirection::Up)
        .await
        .expect("migrate");

    let org = Uuid::now_v7();
    let user = Uuid::now_v7();
    let template = Uuid::now_v7();
    let import_job = Uuid::now_v7();
    let version = Uuid::now_v7();
    let workspace = Uuid::now_v7();
    let build_job = Uuid::now_v7();
    let resource = Uuid::now_v7();
    let parent_agent = Uuid::now_v7();
    let child_agent = Uuid::now_v7();
    let devcontainer = Uuid::now_v7();

    sqlx::query("INSERT INTO organizations (id, name) VALUES ($1, 'dc-exec-org')")
        .bind(org)
        .execute(&pool)
        .await
        .expect("seed organization");
    sqlx::query(
        "INSERT INTO users (id, username, email, name, status)
         VALUES ($1, 'owner', 'owner@example.com', 'owner', 'active')",
    )
    .bind(user)
    .execute(&pool)
    .await
    .expect("seed user");
    sqlx::query(
        "INSERT INTO templates (id, organization_id, name, provisioner, created_by)
         VALUES ($1, $2, 'dc-template', 'terraform', $3)",
    )
    .bind(template)
    .bind(org)
    .bind(user)
    .execute(&pool)
    .await
    .expect("seed template");
    sqlx::query(
        "INSERT INTO provisioner_jobs (id, organization_id, initiator_id, job_type, provisioner, input)
         VALUES ($1, $2, $3, 'template_version_import', 'terraform', '{}')",
    )
    .bind(import_job)
    .bind(org)
    .bind(user)
    .execute(&pool)
    .await
    .expect("seed import job");
    sqlx::query(
        "INSERT INTO template_versions (id, template_id, organization_id, name, created_by, import_job_id)
         VALUES ($1, $2, $3, 'v1', $4, $5)",
    )
    .bind(version)
    .bind(template)
    .bind(org)
    .bind(user)
    .bind(import_job)
    .execute(&pool)
    .await
    .expect("seed template version");
    sqlx::query(
        "INSERT INTO workspaces (id, organization_id, owner_id, template_id, name)
         VALUES ($1, $2, $3, $4, 'devbox')",
    )
    .bind(workspace)
    .bind(org)
    .bind(user)
    .bind(template)
    .execute(&pool)
    .await
    .expect("seed workspace");
    sqlx::query(
        "INSERT INTO provisioner_jobs (id, organization_id, initiator_id, job_type, provisioner, input)
         VALUES ($1, $2, $3, 'workspace_build', 'terraform', '{}')",
    )
    .bind(build_job)
    .bind(org)
    .bind(user)
    .execute(&pool)
    .await
    .expect("seed build job");
    sqlx::query(
        "INSERT INTO workspace_builds
             (id, workspace_id, template_version_id, build_number, transition,
              initiator_id, job_id)
         VALUES ($1, $2, $3, 1, 'start', $4, $5)",
    )
    .bind(Uuid::now_v7())
    .bind(workspace)
    .bind(version)
    .bind(user)
    .bind(build_job)
    .execute(&pool)
    .await
    .expect("seed build");
    sqlx::query(
        "INSERT INTO workspace_resources (id, job_id, transition, type, name)
         VALUES ($1, $2, 'start', 'docker_container', 'dev')",
    )
    .bind(resource)
    .bind(build_job)
    .execute(&pool)
    .await
    .expect("seed resource");
    sqlx::query(
        "INSERT INTO workspace_agents
             (id, resource_id, name, auth_token_hash, architecture,
              operating_system, first_connected_at)
         VALUES ($1, $2, 'main', '\\x00', 'amd64', 'linux', now())",
    )
    .bind(parent_agent)
    .bind(resource)
    .execute(&pool)
    .await
    .expect("seed parent agent");
    sqlx::query(
        "INSERT INTO workspace_agents
             (id, resource_id, name, auth_token_hash, architecture,
              operating_system, parent_id, audience)
         VALUES ($1, $2, 'child', NULL, 'amd64', 'linux', $3, 'devcontainer_child')",
    )
    .bind(child_agent)
    .bind(resource)
    .bind(parent_agent)
    .execute(&pool)
    .await
    .expect("seed child agent");
    sqlx::query(
        "INSERT INTO workspace_devcontainers
             (id, organization_id, workspace_id, parent_agent_id, agent_id,
              name, workspace_folder, config_path, image, config_hash,
              status, forward_ports)
         VALUES ($1, $2, $3, $4, $5, 'alpha', '/work/alpha',
                 '/work/alpha/.devcontainer/devcontainer.json', '', '',
                 'stopped', '{}')",
    )
    .bind(devcontainer)
    .bind(org)
    .bind(workspace)
    .bind(parent_agent)
    .bind(child_agent)
    .execute(&pool)
    .await
    .expect("seed devcontainer");

    let keyring = Arc::new(EphemeralKeyRing::dev());
    let service = Arc::new(AgentService::new(keyring.clone()));
    let state = AppState::with_options(
        libredev_config::Deployment::default(),
        ServerOptions::default(),
        Some(pool.clone()),
        Arc::new(NoopRegistry),
    );
    let app = Router::new()
        .nest("/api/v1", agents::agent_routes(Arc::clone(&service)))
        .with_state(state);

    Some(Fixture {
        _pg: pg,
        _db: db,
        pool,
        app,
        service,
        child_agent,
        devcontainer,
    })
}

async fn post_json(
    app: &Router,
    path: &str,
    token: &str,
    body: serde_json::Value,
) -> (StatusCode, serde_json::Value) {
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("http://localhost{path}"))
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body.to_string()))
                .expect("request"),
        )
        .await
        .expect("response");
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 64 * 1024)
        .await
        .expect("body");
    let json = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
    (status, json)
}

fn hello_body() -> serde_json::Value {
    json!({
        "agent_version": "test",
        "os": "linux",
        "arch": "amd64",
        "pid": 1,
        "boot_id": "fixture-boot",
        "hostname": "fixture"
    })
}

async fn bootstrap_hash_row(fix: &Fixture) -> (String, Vec<u8>) {
    let token = AgentToken::generate().expect("mint bootstrap token");
    let hash = fix.service.keyring.hash(&token).expect("hash bootstrap");
    let expires = chrono::Utc::now() + chrono::Duration::seconds(60);
    assert!(
        store::mint_bootstrap(
            &fix.pool,
            fix.devcontainer,
            &hash,
            expires,
            fix.service.keyring.as_ref(),
        )
        .await
        .expect("mint bootstrap")
    );
    (token.as_str(), hash)
}

async fn bootstrap_columns(
    fix: &Fixture,
) -> (Option<Vec<u8>>, Option<chrono::DateTime<chrono::Utc>>) {
    sqlx::query("SELECT bootstrap_token_hash, bootstrap_expires_at FROM workspace_devcontainers WHERE id = $1")
        .bind(fix.devcontainer)
        .fetch_one(&fix.pool)
        .await
        .map(|row| (row.get(0), row.get(1)))
        .expect("read bootstrap columns")
}

/// Spec 38 section 4: the bootstrap credential authenticates `POST /hello`,
/// the hello consumes it, and the response carries the child's permanent
/// token, which then authenticates normally. A replay of the consumed
/// bootstrap is a 401.
#[tokio::test]
async fn bootstrap_hello_upgrades_and_consumes() {
    let Some(fix) = fixture("dcexec-hello").await else {
        eprintln!("SKIP bootstrap_hello_upgrades_and_consumes: Postgres is unavailable");
        return;
    };
    let (bootstrap, _hash) = bootstrap_hash_row(&fix).await;

    let (status, body) = post_json(&fix.app, "/api/v1/agent/hello", &bootstrap, hello_body()).await;
    assert_eq!(status, StatusCode::OK, "bootstrap hello: {body}");
    let rotated = body["rotated_token"]
        .as_str()
        .expect("rotated token present");
    assert!(
        rotated.starts_with("ldv_ag_"),
        "rotated token shape: {rotated}"
    );

    // The pair is cleared on the upgrade; the presented hash is gone.
    let (stored, expires) = bootstrap_columns(&fix).await;
    assert_eq!(stored, None, "bootstrap hash consumed");
    assert_eq!(expires, None, "bootstrap expiry consumed");

    // The permanent token is live on the agent row and authenticates.
    let stored_hash: Option<Vec<u8>> =
        sqlx::query("SELECT auth_token_hash FROM workspace_agents WHERE id = $1")
            .bind(fix.child_agent)
            .fetch_one(&fix.pool)
            .await
            .map(|row| row.get(0))
            .expect("read agent hash");
    assert_eq!(
        stored_hash.as_deref(),
        Some(
            fix.service
                .keyring
                .hash(&AgentToken::parse(rotated).expect("parse rotated token"))
                .expect("hash rotated")
                .as_slice()
        ),
        "the row carries the rotated token's hash"
    );
    let (status, _) = post_json(&fix.app, "/api/v1/agent/hello", rotated, hello_body()).await;
    assert_eq!(status, StatusCode::OK, "rotated token authenticates");

    // Replaying the consumed bootstrap reads as any bad credential.
    let (status, body) = post_json(&fix.app, "/api/v1/agent/hello", &bootstrap, hello_body()).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "bootstrap replay: {body}");
}

/// Spec 38 section 4: the bootstrap credential authenticates hello and
/// nothing else, and an expired credential never authenticates. The
/// rejected requests leave the mint untouched (the controller owns its
/// expiry/re-mint cycle).
#[tokio::test]
async fn bootstrap_is_hello_scoped_and_expiry_is_enforced() {
    let Some(fix) = fixture("dcexec-scope").await else {
        eprintln!("SKIP bootstrap_is_hello_scoped_and_expiry_is_enforced: Postgres is unavailable");
        return;
    };
    let (bootstrap, original_hash) = bootstrap_hash_row(&fix).await;

    // A non-hello route with the bootstrap token is a plain 401.
    let heartbeat = json!({"status":"ok","latency_ms":1,"epoch":1});
    let (status, body) =
        post_json(&fix.app, "/api/v1/agent/heartbeat", &bootstrap, heartbeat).await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "bootstrap heartbeat: {body}"
    );
    let (stored, _) = bootstrap_columns(&fix).await;
    assert!(stored.is_some(), "the rejected request consumed nothing");

    // Expiry (the 60s reconnect window, spec 38 section 12): an already-dead
    // replacement rolls back, returns no success/plaintext, and cannot replace
    // the still-live predecessor.
    let token = AgentToken::generate().expect("mint expired token");
    let hash = fix.service.keyring.hash(&token).expect("hash");
    let past = chrono::Utc::now() - chrono::Duration::seconds(5);
    assert!(
        !store::mint_bootstrap(
            &fix.pool,
            fix.devcontainer,
            &hash,
            past,
            fix.service.keyring.as_ref(),
        )
        .await
        .expect("reject expired re-mint"),
        "expired bootstrap mint is refused before commit"
    );
    let (status, _) = post_json(
        &fix.app,
        "/api/v1/agent/hello",
        &token.as_str(),
        hello_body(),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "expired bootstrap");
    let (stored, expires) = bootstrap_columns(&fix).await;
    assert_eq!(stored.as_deref(), Some(original_hash.as_slice()));
    assert!(expires.is_some(), "rejected replacement preserves the old pair");
    assert!(
        store::find_live_bootstrap(&fix.pool, &[original_hash])
            .await
            .expect("read preserved bootstrap")
            .is_some(),
        "consume-first availability survives the rejected replacement"
    );
}

/// Spec 38 section 9 (LDC05): the `devcontainer` log source is server-owned.
/// A child registering the reserved display name or the reserved source id,
/// or appending to the reserved id through the agent API, gets 409.
#[tokio::test]
async fn reserved_devcontainer_log_source_is_closed_to_the_agent_api() {
    let Some(fix) = fixture("dcexec-ldc05").await else {
        eprintln!(
            "SKIP reserved_devcontainer_log_source_is_closed_to_the_agent_api: Postgres unavailable"
        );
        return;
    };
    // Give the child a permanent token (the upgrade the hello would mint).
    let token = AgentToken::generate().expect("mint child token");
    let hash = fix.service.keyring.hash(&token).expect("hash child");
    sqlx::query("UPDATE workspace_agents SET auth_token_hash = $2 WHERE id = $1")
        .bind(fix.child_agent)
        .bind(&hash)
        .execute(&fix.pool)
        .await
        .expect("set child token");
    let token = token.as_str();

    let reserved_id = store::reserved_log_source_id(fix.child_agent).to_string();

    // Registration under the reserved display name is refused (409) even
    // with a fresh id.
    let (status, body) = post_json(
        &fix.app,
        "/api/v1/agent/log-sources",
        &token,
        json!({"id": Uuid::now_v7().to_string(), "display_name": "devcontainer", "icon": "terminal"}),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "reserved name: {body}");
    assert!(
        body.to_string().contains("LDC05"),
        "the conflict names the code: {body}"
    );

    // Registration under the reserved id is refused too.
    let (status, _) = post_json(
        &fix.app,
        "/api/v1/agent/log-sources",
        &token,
        json!({"id": reserved_id.clone(), "display_name": "mine", "icon": "terminal"}),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "reserved id registration");

    // And appending to the reserved id, whether or not the source exists.
    let (status, _) = post_json(
        &fix.app,
        &format!("/api/v1/agent/logs/{reserved_id}"),
        &token,
        json!({"seq_from": 0, "seq_len": 0, "logs": []}),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "reserved append");

    // A normal source for the same child still registers (the guard is
    // reservation-scoped, not source-blind).
    let (status, body) = post_json(
        &fix.app,
        "/api/v1/agent/log-sources",
        &token,
        json!({"id": Uuid::now_v7().to_string(), "display_name": "app", "icon": "terminal"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "normal source: {body}");
}

/// Spec 38 section 12 (LDC01): with `devcontainers_enabled` but an
/// unreachable socket, the gate answers the frozen-management 503 naming
/// the socket, every executor verb refuses before touching the daemon, and
/// the reconcile sweep skips instead of erroring. The row stays untouched.
#[tokio::test]
async fn daemon_loss_freezes_management_with_ldc01() {
    let Some(fix) = fixture("dcexec-ldc01").await else {
        eprintln!("SKIP daemon_loss_freezes_management_with_ldc01: Postgres is unavailable");
        return;
    };
    let socket = format!(
        "/tmp/libredev-devcontainers-exec-{}/docker.sock",
        Uuid::now_v7()
    );
    let controller = DockerController::new(
        fix.pool.clone(),
        Arc::new(libredev_server::audit::AuditRecorder::new(Arc::new(
            libredev_server::audit::SqlAuditStore::new(fix.pool.clone()),
        ))),
        Arc::clone(&fix.service),
        "http://127.0.0.1:1".to_owned(),
        libredev_server::devcontainers::executor::ControllerConfig {
            docker_host: socket.clone(),
            registry_allowlist: vec!["docker.io".to_owned()],
            registry_denylist: Vec::new(),
            max_containers_per_workspace: 8,
            gpu_enabled: false,
            child_cpu_default_milli: 0,
            child_cpu_max_milli: 0,
            child_memory_default_mb: 0,
            child_memory_max_mb: 0,
            agent_binary: None,
        },
    )
    .expect("the controller builds over any unix path");

    let error = controller
        .daemon_gate()
        .await
        .expect_err("an absent socket freezes the gate");
    let message = error.error.message();
    assert!(message.contains("LDC01"), "gate names the code: {message}");
    assert!(
        message.contains(&socket),
        "gate names the socket: {message}"
    );

    // The freeze holds without re-probing mid-window: the second verdict is
    // the same refusal.
    let again = controller
        .daemon_gate()
        .await
        .expect_err("the freeze window keeps refusing");
    assert!(again.error.message().contains("LDC01"));

    // The lifecycle verbs refuse with LDC01 before any daemon call, and the
    // reconcile sweep skips: no panic, no row writes. The row carries a
    // container handle so stop and remove reach the gate too (a row with
    // nothing to stop is a no-op success by design).
    sqlx::query("UPDATE workspace_devcontainers SET container_id = $2 WHERE id = $1")
        .bind(fix.devcontainer)
        .bind("deadbeef0123456789")
        .execute(&fix.pool)
        .await
        .expect("seed container handle");
    let row = store::get_by_agent(&fix.pool, fix.child_agent)
        .await
        .expect("load row")
        .expect("row present");
    for outcome in [
        controller.recreate(&row).await,
        controller.stop(&row).await,
        controller.remove(&row).await,
    ] {
        let error = outcome.expect_err("verbs freeze while the daemon is down");
        assert!(error.error.message().contains("LDC01"));
    }
    controller.reconcile().await;

    let (status, error_text): (String, String) =
        sqlx::query("SELECT status, error FROM workspace_devcontainers WHERE id = $1")
            .bind(fix.devcontainer)
            .fetch_one(&fix.pool)
            .await
            .map(|row| (row.get(0), row.get(1)))
            .expect("row state after frozen management");
    assert_eq!(status, "stopped", "the controller wrote no status");
    assert_eq!(error_text, "", "the controller wrote no error text");
}

/// Spec 38 section 12: enabling `devcontainers_enabled` with a non-unix
/// daemon endpoint is a boot-time refusal (unix sockets only, section 14).
#[tokio::test]
async fn non_unix_daemon_endpoint_refuses_construction() {
    let error = DockerController::new(
        // A pool is required by the constructor signature, but endpoint
        // validation must reject before any use; a lazy pool on a bogus URL
        // never connects.
        sqlx::postgres::PgPoolOptions::new()
            .max_connections(1)
            .connect_lazy("postgres://invalid.invalid/db")
            .expect("lazy pool"),
        Arc::new(libredev_server::audit::AuditRecorder::new(Arc::new(
            libredev_server::audit::InMemoryStore::default(),
        ))),
        Arc::new(AgentService::new(Arc::new(EphemeralKeyRing::dev()))),
        "http://127.0.0.1:1".to_owned(),
        libredev_server::devcontainers::executor::ControllerConfig {
            docker_host: "tcp://127.0.0.1:2375".to_owned(),
            registry_allowlist: Vec::new(),
            registry_denylist: Vec::new(),
            max_containers_per_workspace: 8,
            gpu_enabled: false,
            child_cpu_default_milli: 0,
            child_cpu_max_milli: 0,
            child_memory_default_mb: 0,
            child_memory_max_mb: 0,
            agent_binary: None,
        },
    )
    .err()
    .expect("tcp endpoints are refused at construction");
    assert!(error.error.message().contains("LDC01"));
}
