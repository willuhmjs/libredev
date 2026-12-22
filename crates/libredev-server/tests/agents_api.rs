//! End-to-end tests for the `/api/v1/agent/*` control surface against real
//! Postgres (spec 07, spec 02 "Agents (control)").
//!
//! The fixture seeds the full chain `organization -> user -> template ->
//! template_version -> provisioner job -> workspace -> build -> resource ->
//! agent` and mints each agent token through the same keyring the service
//! verifies with, so the wire traffic carries a canonical `ldv_ag_`
//! credential. Requests drive the mounted router through `tower::oneshot`.
//!
//! Build note: this file (and `src/agents/`) needs the workspace wiring
//! listed in `src/agents/HANDOFFS.md`: `pub mod agents;` in `src/lib.rs` and
//! the `libredev-agent-token` dependency in `Cargo.toml`.

use std::sync::Arc;

use axum::{
    Router,
    body::Body,
    http::{Method, Request, StatusCode, header},
};
use chrono::{DateTime, Utc};
use libredev_agent_api::{
    AgentLifecycle, AppHealth, AppHealthReport, AppHealthRequest, CloseRequest, ConnectionEvent,
    ConnectionEventsRequest, HeartbeatRequest, HelloRequest, HelloResponse, LifecycleRequest,
    LogBatchRequest, LogBatchResponse, LogEntry, LogLevel, LogSource, LogSourcesResponse, Manifest,
    MetadataReport, MetadataRequest, ScriptStage, ScriptStatus, ScriptTiming, ScriptTimingsRequest,
    StatsReport, StatsRequest, StatsResponse,
};
use libredev_agent_token::AgentToken;
use libredev_db::{FreshDb, MigrateDirection, TestPg, bundled_migrations, migrate};
use libredev_server::agents::{AgentService, EphemeralKeyRing, KeyRing, RingEntry};
use libredev_server::shutdown::NoopRegistry;
use libredev_server::{AppState, ServerOptions, agents};
use serde_json::Value;
use sqlx::{PgPool, Row};
use tower::ServiceExt;
use uuid::Uuid;

struct Fixture {
    // Keeps the backing Postgres (container or env server) alive for the
    // whole test; dropping it removes the container and every later query
    // would hit a dead port.
    _pg: TestPg,
    db: FreshDb,
    pool: PgPool,
    service: Arc<AgentService>,
    app: Router,
    // Owned agent context.
    agent: Uuid,
    token: String,
    workspace: Uuid,
    app_id: Uuid,
    script: Uuid,
    // Foreign agent under the same build, for cross-reference tests.
    #[allow(dead_code)] // fixture identity; read via SQL joins, not field access
    foreign_agent: Uuid,
    foreign_token: String,
    foreign_app: Uuid,
}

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

    let keyring = Arc::new(EphemeralKeyRing::dev());
    let service = Arc::new(AgentService::new(keyring.clone()));
    let state = AppState::with_options(
        libredev_config::Deployment::default(),
        ServerOptions::default(),
        Some(pool.clone()),
        Arc::new(NoopRegistry),
    );
    let app = Router::new()
        .nest("/api/v1", agents::agent_routes(service.clone()))
        .with_state(state);

    let chain = seed_chain(&pool).await;
    let token = AgentToken::generate().expect("mint agent token");
    let foreign_token = AgentToken::generate().expect("mint foreign agent token");
    insert_agent(
        &pool,
        chain.agent,
        chain.resource,
        "agent-a",
        &keyring.hash(&token).expect("hash"),
    )
    .await;
    insert_agent(
        &pool,
        chain.foreign_agent,
        chain.resource,
        "agent-b",
        &keyring.hash(&foreign_token).expect("hash"),
    )
    .await;
    seed_resources(&pool, &chain).await;

    Some(Fixture {
        _pg: pg,
        db,
        pool,
        service,
        app,
        agent: chain.agent,
        token: token.as_str(),
        workspace: chain.workspace,
        app_id: chain.app_id,
        script: chain.script,
        foreign_agent: chain.foreign_agent,
        foreign_token: foreign_token.as_str(),
        foreign_app: chain.foreign_app,
    })
}

struct Chain {
    workspace: Uuid,
    build: Uuid,
    resource: Uuid,
    agent: Uuid,
    foreign_agent: Uuid,
    app_id: Uuid,
    foreign_app: Uuid,
    script: Uuid,
}

/// Seeds everything up to (not including) the agent rows. Static statements
/// with bound ids only.
async fn seed_chain(pool: &PgPool) -> Chain {
    let org = Uuid::now_v7();
    let user = Uuid::now_v7();
    let template = Uuid::now_v7();
    let import_job = Uuid::now_v7();
    let version = Uuid::now_v7();
    let workspace = Uuid::now_v7();
    let build_job = Uuid::now_v7();
    let build = Uuid::now_v7();
    let resource = Uuid::now_v7();
    let agent = Uuid::now_v7();
    let foreign_agent = Uuid::now_v7();
    let app_id = Uuid::now_v7();
    let foreign_app = Uuid::now_v7();
    let script = Uuid::now_v7();

    sqlx::query("INSERT INTO organizations (id, name) VALUES ($1, 'fix-org')")
        .bind(org)
        .execute(pool)
        .await
        .expect("seed organization");
    sqlx::query(
        "INSERT INTO users (id, username, email, name, status)
         VALUES ($1, 'owner', 'owner@example.com', 'owner', 'active')",
    )
    .bind(user)
    .execute(pool)
    .await
    .expect("seed user");
    sqlx::query(
        "INSERT INTO templates (id, organization_id, name, provisioner, created_by)
         VALUES ($1, $2, 'fix-template', 'terraform', $3)",
    )
    .bind(template)
    .bind(org)
    .bind(user)
    .execute(pool)
    .await
    .expect("seed template");
    sqlx::query(
        "INSERT INTO provisioner_jobs (id, organization_id, initiator_id, job_type, provisioner, input)
         VALUES ($1, $2, $3, 'template_version_import', 'terraform', '{}')",
    )
    .bind(import_job)
    .bind(org)
    .bind(user)
    .execute(pool)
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
    .execute(pool)
    .await
    .expect("seed template version");
    sqlx::query(
        "INSERT INTO workspaces (id, organization_id, owner_id, template_id, name)
         VALUES ($1, $2, $3, $4, 'fix-ws')",
    )
    .bind(workspace)
    .bind(org)
    .bind(user)
    .bind(template)
    .execute(pool)
    .await
    .expect("seed workspace");
    sqlx::query(
        "INSERT INTO provisioner_jobs (id, organization_id, initiator_id, job_type, provisioner, input)
         VALUES ($1, $2, $3, 'workspace_build', 'terraform', '{}')",
    )
    .bind(build_job)
    .bind(org)
    .bind(user)
    .execute(pool)
    .await
    .expect("seed build job");
    sqlx::query(
        "INSERT INTO workspace_builds (id, workspace_id, template_version_id, build_number, transition, initiator_id, job_id)
         VALUES ($1, $2, $3, 1, 'start', $4, $5)",
    )
    .bind(build)
    .bind(workspace)
    .bind(version)
    .bind(user)
    .bind(build_job)
    .execute(pool)
    .await
    .expect("seed build");
    sqlx::query(
        "INSERT INTO workspace_resources (id, job_id, transition, type, name)
         VALUES ($1, $2, 'start', 'docker_container', 'dev')",
    )
    .bind(resource)
    .bind(build_job)
    .execute(pool)
    .await
    .expect("seed resource");

    Chain {
        workspace,
        build,
        resource,
        agent,
        foreign_agent,
        app_id,
        foreign_app,
        script,
    }
}

async fn insert_agent(pool: &PgPool, id: Uuid, resource: Uuid, name: &str, hash: &[u8]) {
    sqlx::query(
        "INSERT INTO workspace_agents (id, resource_id, name, auth_token_hash, architecture, operating_system)
         VALUES ($1, $2, $3, $4, 'unknown', 'linux')",
    )
    .bind(id)
    .bind(resource)
    .bind(name)
    .bind(hash)
    .execute(pool)
    .await
    .expect("insert agent");
}

async fn seed_resources(pool: &PgPool, chain: &Chain) {
    sqlx::query(
        "INSERT INTO workspace_apps (id, agent_id, slug, display_name)
         VALUES ($1, $2, 'vscode', 'VS Code')",
    )
    .bind(chain.app_id)
    .bind(chain.agent)
    .execute(pool)
    .await
    .expect("seed app");
    sqlx::query(
        "INSERT INTO workspace_apps (id, agent_id, slug, display_name)
         VALUES ($1, $2, 'jetbrains', 'JetBrains')",
    )
    .bind(chain.foreign_app)
    .bind(chain.foreign_agent)
    .execute(pool)
    .await
    .expect("seed foreign app");
    sqlx::query(
        "INSERT INTO workspace_agent_scripts
                (id, workspace_agent_id, script, run_on_start, display_name)
         VALUES ($1, $2, 'echo setup', TRUE, 'Setup')",
    )
    .bind(chain.script)
    .bind(chain.agent)
    .execute(pool)
    .await
    .expect("seed script");
    sqlx::query(
        "INSERT INTO workspace_secrets
                (workspace_id, workspace_build_id, name, value, env_name, source)
         VALUES ($1, $2, 'GH_TOKEN', 'gh-secret', 'GH_TOKEN', 'request')",
    )
    .bind(chain.workspace)
    .bind(chain.build)
    .execute(pool)
    .await
    .expect("seed secret");
}

// ---------------------------------------------------------------------------
// Request helpers
// ---------------------------------------------------------------------------

async fn call(
    app: &Router,
    method: Method,
    path: &str,
    token: Option<&str>,
    body: Option<Body>,
) -> (StatusCode, Value) {
    let mut builder = Request::builder()
        .method(method)
        .uri(format!("http://localhost/api/v1/agent{path}"))
        .header(header::CONTENT_TYPE, "application/json");
    if let Some(token) = token {
        builder = builder.header(header::AUTHORIZATION, format!("Bearer {token}"));
    }
    let request = builder
        .body(body.unwrap_or_else(Body::empty))
        .expect("request");
    let response = app
        .clone()
        .oneshot(request)
        .await
        .expect("handler response");
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("read body");
    let value = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes)
            .unwrap_or(Value::String(String::from_utf8_lossy(&bytes).into_owned()))
    };
    (status, value)
}

async fn post_json<T: serde::Serialize>(
    app: &Router,
    path: &str,
    token: &str,
    payload: &T,
) -> (StatusCode, Value) {
    let body = Body::from(serde_json::to_vec(payload).expect("serialize payload"));
    call(app, Method::POST, path, Some(token), Some(body)).await
}

async fn get(app: &Router, path: &str, token: &str) -> (StatusCode, Value) {
    call(app, Method::GET, path, Some(token), None).await
}

fn hello_request() -> HelloRequest {
    HelloRequest {
        agent_version: "1.0.0-dev".to_owned(),
        os: "linux".to_owned(),
        arch: "amd64".to_owned(),
        pid: 42,
        boot_id: "boot-1".to_owned(),
        hostname: "dev".to_owned(),
        capabilities: Vec::new(),
        resume: None,
    }
}

async fn hello(fixture: &Fixture) -> HelloResponse {
    let (status, body) = post_json(&fixture.app, "/hello", &fixture.token, &hello_request()).await;
    assert_eq!(status, StatusCode::OK, "hello body: {body}");
    serde_json::from_value(body).expect("hello response DTO")
}

// ---------------------------------------------------------------------------
// Authentication
// ---------------------------------------------------------------------------

#[tokio::test]
async fn unauthenticated_requests_are_rejected() {
    let Some(fixture) = fixture("authn").await else {
        return;
    };

    let (status, _) = call(
        &fixture.app,
        Method::POST,
        "/hello",
        None,
        Some(Body::from(serde_json::to_vec(&hello_request()).unwrap())),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "missing credential");

    let other = AgentToken::generate().expect("mint unknown token");
    let (status, _) = post_json(&fixture.app, "/hello", &other.as_str(), &hello_request()).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "unknown agent token");

    // A structurally valid token of another type must be rejected as surely
    // as a wrong secret.
    let wrong_type = other.as_str().replacen("ldv_ag_", "ldv_at_", 1);
    let (status, _) = post_json(&fixture.app, "/hello", &wrong_type, &hello_request()).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "non-agent token type");

    fixture.cleanup().await;
}

#[tokio::test]
async fn deleted_agent_token_is_unauthorized() {
    let Some(fixture) = fixture("deleted").await else {
        return;
    };

    sqlx::query("UPDATE workspace_agents SET deleted_at = now() WHERE id = $1")
        .bind(fixture.agent)
        .execute(&fixture.pool)
        .await
        .expect("soft delete");

    let (status, _) = post_json(&fixture.app, "/hello", &fixture.token, &hello_request()).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "revoked token");
    fixture.cleanup().await;
}

#[tokio::test]
async fn token_hashed_under_retired_sequence_is_unauthorized() {
    // The agent row was hashed under sequence 1, which has since been
    // retired; lookup offers no candidate for it (spec 35 section 3.2).
    let Some(fixture) = fixture("retired").await else {
        return;
    };

    let retired_key = [7_u8; 32];
    let pre_retirement = EphemeralKeyRing::new(vec![entry(1, retired_key, None)], 1);
    let token = AgentToken::generate().expect("mint token");
    let stored = pre_retirement.hash(&token).expect("hash under seq 1");
    sqlx::query("UPDATE workspace_agents SET auth_token_hash = $2 WHERE id = $1")
        .bind(fixture.agent)
        .bind(&stored)
        .execute(&fixture.pool)
        .await
        .expect("rehash row");

    // A ring where sequence 1 is deleted and 2 is active must not resolve
    // the presented token.
    let ring = EphemeralKeyRing::new(
        vec![
            entry(2, [9_u8; 32], None),
            entry(
                1,
                retired_key,
                Some(Utc::now() - chrono::Duration::hours(24)),
            ),
        ],
        2,
    );
    let state = AppState::with_options(
        libredev_config::Deployment::default(),
        ServerOptions::default(),
        Some(fixture.pool.clone()),
        Arc::new(NoopRegistry),
    );
    let app = Router::new()
        .nest(
            "/api/v1",
            agents::agent_routes(Arc::new(AgentService::new(Arc::new(ring)))),
        )
        .with_state(state);

    let (status, _) = post_json(&app, "/hello", &token.as_str(), &hello_request()).await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "a retired keyring sequence must not authenticate"
    );
    fixture.cleanup().await;
}

// ---------------------------------------------------------------------------
// Epoch protocol
// ---------------------------------------------------------------------------

#[tokio::test]
async fn hello_opens_epoch_and_stamps_liveness() {
    let Some(fixture) = fixture("hello").await else {
        return;
    };

    let response = hello(&fixture).await;
    assert_eq!(response.epoch, 1);
    assert_ne!(response.session_id, "");
    // Mesh and relay are enabled by default (spec 08), so hello carries the
    // discovery hints (spec 08 shape, spec 07 Connection/handshake).
    let mesh = response.mesh.expect("mesh bootstrap on by default");
    assert_eq!(mesh["coordinate_path"], "/api/v1/mesh/coordinate");
    assert!(response.rotated_token.is_none());

    let row = sqlx::query(
        "SELECT architecture, operating_system,
                first_connected_at IS NOT NULL AS connected,
                disconnected_at IS NULL AS live
           FROM workspace_agents WHERE id = $1",
    )
    .bind(fixture.agent)
    .fetch_one(&fixture.pool)
    .await
    .expect("agent row");
    assert_eq!(row.get::<String, _>("architecture"), "amd64");
    assert_eq!(row.get::<String, _>("operating_system"), "linux");
    assert!(row.get::<bool, _>("connected"));
    assert!(row.get::<bool, _>("live"));

    fixture.cleanup().await;
}

#[tokio::test]
async fn report_cycle_accepts_live_epoch_and_close_retires_it() {
    let Some(fixture) = fixture("cycle").await else {
        return;
    };

    let epoch = hello(&fixture).await.epoch;

    let (status, body) = post_json(
        &fixture.app,
        "/startup",
        &fixture.token,
        &serde_json::json!({
            "epoch": epoch,
            "version": "1.0.0-dev",
            "expanded_directory": "/home/coder",
            "subsystems": []
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "startup body: {body}");
    let directory: String =
        sqlx::query_scalar("SELECT directory FROM workspace_agents WHERE id = $1")
            .bind(fixture.agent)
            .fetch_one(&fixture.pool)
            .await
            .expect("agent row");
    assert_eq!(directory, "/home/coder");

    let (status, body) = post_json(
        &fixture.app,
        "/heartbeat",
        &fixture.token,
        &HeartbeatRequest {
            epoch,
            seq: 1,
            uptime_ms: 5_000,
            last_control_ack: None,
        },
    )
    .await;
    assert_eq!(status, StatusCode::OK, "heartbeat body: {body}");
    assert_eq!(body["control"], "none");
    assert_eq!(body["next_interval_ms"], 20_000);

    let (status, body) = post_json(
        &fixture.app,
        "/stats",
        &fixture.token,
        &StatsRequest {
            epoch,
            stats: StatsReport {
                session_count: 3,
                rx_bytes: 120,
                tx_bytes: 340,
                connections_by_protocol: std::collections::BTreeMap::from([
                    ("tailscale".to_owned(), 2),
                    ("direct".to_owned(), 1),
                ]),
                cpu_percent: 12.5,
                memory_bytes: 4_096,
            },
            metrics: Vec::new(),
        },
    )
    .await;
    assert_eq!(status, StatusCode::OK, "stats body: {body}");
    let stats_dto: StatsResponse = serde_json::from_value(body).expect("stats DTO");
    assert_eq!(stats_dto.report_interval_ms, 60_000);

    let proto: String = sqlx::query_scalar(
        "SELECT connections_by_proto::text FROM agent_stats WHERE agent_id = $1",
    )
    .bind(fixture.agent)
    .fetch_one(&fixture.pool)
    .await
    .expect("stats row");
    assert!(proto.contains("tailscale"), "proto map persisted: {proto}");

    let (status, body) = post_json(
        &fixture.app,
        "/close",
        &fixture.token,
        &CloseRequest {
            epoch,
            exit_code: 0,
            reason: "shutdown".to_owned(),
        },
    )
    .await;
    assert_eq!(status, StatusCode::OK, "close body: {body}");

    // After close the epoch is retired: retries conflict, forcing a redial.
    let (status, body) = post_json(
        &fixture.app,
        "/heartbeat",
        &fixture.token,
        &HeartbeatRequest {
            epoch,
            seq: 2,
            uptime_ms: 6_000,
            last_control_ack: None,
        },
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "closed epoch body: {body}");
    assert!(
        body.to_string().contains("stale_epoch"),
        "409 carries the stale-epoch marker: {body}"
    );

    let disconnected: bool = sqlx::query_scalar(
        "SELECT disconnected_at IS NOT NULL FROM workspace_agents WHERE id = $1",
    )
    .bind(fixture.agent)
    .fetch_one(&fixture.pool)
    .await
    .expect("agent row");
    assert!(disconnected, "close marks the agent disconnected");

    fixture.cleanup().await;
}

#[tokio::test]
async fn reports_with_stale_epoch_conflict() {
    let Some(fixture) = fixture("stale").await else {
        return;
    };
    hello(&fixture).await;

    let (status, body) = post_json(
        &fixture.app,
        "/startup",
        &fixture.token,
        &serde_json::json!({
            "epoch": 99, "version": "1.0.0-dev",
            "expanded_directory": "", "subsystems": []
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "body: {body}");
    assert!(body.to_string().contains("stale_epoch"));
    fixture.cleanup().await;
}

#[tokio::test]
async fn hello_reopens_a_newer_epoch() {
    let Some(fixture) = fixture("rehello").await else {
        return;
    };
    let first = hello(&fixture).await;
    let second = hello(&fixture).await;
    assert!(second.epoch > first.epoch);
    let (status, _) = post_json(
        &fixture.app,
        "/heartbeat",
        &fixture.token,
        &HeartbeatRequest {
            epoch: first.epoch,
            seq: 1,
            uptime_ms: 1,
            last_control_ack: None,
        },
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    fixture.cleanup().await;
}

#[tokio::test]
async fn heartbeat_delivers_queued_control() {
    let Some(fixture) = fixture("control").await else {
        return;
    };
    let epoch = hello(&fixture).await.epoch;

    fixture.service.push_control(
        fixture.agent,
        libredev_agent_api::HeartbeatControl::Shutdown,
        None,
    );
    let (status, body) = post_json(
        &fixture.app,
        "/heartbeat",
        &fixture.token,
        &HeartbeatRequest {
            epoch,
            seq: 1,
            uptime_ms: 1,
            last_control_ack: None,
        },
    )
    .await;
    assert_eq!(status, StatusCode::OK, "body: {body}");
    assert_eq!(body["control"], "shutdown", "queued control flushed");

    let (status, body) = post_json(
        &fixture.app,
        "/heartbeat",
        &fixture.token,
        &HeartbeatRequest {
            epoch,
            seq: 2,
            uptime_ms: 2,
            last_control_ack: None,
        },
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["control"], "none", "control is delivered once");
    fixture.cleanup().await;
}

// ---------------------------------------------------------------------------
// Manifest
// ---------------------------------------------------------------------------

#[tokio::test]
async fn manifest_reports_identity_apps_scripts_secrets() {
    let Some(fixture) = fixture("manifest").await else {
        return;
    };

    let (status, body) = get(&fixture.app, "/manifest", &fixture.token).await;
    assert_eq!(status, StatusCode::OK, "manifest body: {body}");
    let manifest: Manifest = serde_json::from_value(body).expect("manifest DTO");

    assert_eq!(manifest.agent_id, fixture.agent.to_string());
    assert_eq!(manifest.agent_name, "agent-a");
    assert_eq!(manifest.owner_username, "owner");
    assert_eq!(manifest.workspace_id, fixture.workspace.to_string());
    assert_eq!(manifest.parent_id, "");
    assert_eq!(manifest.apps.len(), 1);
    assert_eq!(manifest.apps[0].slug, "vscode");
    assert_eq!(manifest.scripts.len(), 1);
    assert_eq!(manifest.scripts[0].display_name, "Setup");
    assert_ne!(manifest.scripts[0].resource_address, "");
    assert_eq!(manifest.secrets.len(), 1);
    assert_eq!(manifest.secrets[0].name, "GH_TOKEN");
    assert_eq!(manifest.secrets[0].value, "gh-secret");
    // Sections without a relational home stay honest (see HANDOFFS.md).
    assert!(manifest.environment_variables.is_empty());
    assert_eq!(
        manifest.metadata,
        [] as [libredev_agent_api::MetadataCollector; 0]
    );
    assert!(!manifest.disable_direct_connections);

    // The foreign agent's manifest sees none of these resources.
    let (status, body) = get(&fixture.app, "/manifest", &fixture.foreign_token).await;
    assert_eq!(status, StatusCode::OK);
    let foreign: Manifest = serde_json::from_value(body).expect("foreign manifest DTO");
    assert_eq!(foreign.agent_name, "agent-b");
    assert_eq!(foreign.apps.len(), 1);
    assert_eq!(foreign.apps[0].slug, "jetbrains");
    assert_eq!(foreign.scripts, [] as [libredev_agent_api::ScriptSpec; 0]);
    // Secrets are per-build injections (spec 01: UNIQUE (build, name)), and
    // the foreign agent shares this build, so it sees the same set.
    assert_eq!(foreign.secrets.len(), 1);
    assert_eq!(foreign.secrets[0].name, "GH_TOKEN");

    fixture.cleanup().await;
}

// ---------------------------------------------------------------------------
// Lifecycle
// ---------------------------------------------------------------------------

fn lifecycle(state: AgentLifecycle, key: &str) -> LifecycleRequest {
    LifecycleRequest {
        state,
        changed_at: Utc::now(),
        idempotency_key: key.to_owned(),
    }
}

#[tokio::test]
async fn lifecycle_moves_forward_rejects_downgrade_and_audits() {
    let Some(fixture) = fixture("lifecycle").await else {
        return;
    };

    let (status, body) = post_json(
        &fixture.app,
        "/lifecycle",
        &fixture.token,
        &lifecycle(AgentLifecycle::Starting, "lc-1"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "starting body: {body}");
    assert_eq!(body["ok"], true);
    assert_eq!(body["applied_state"], "starting");

    let (status, body) = post_json(
        &fixture.app,
        "/lifecycle",
        &fixture.token,
        &lifecycle(AgentLifecycle::Ready, "lc-2"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "ready body: {body}");
    assert_eq!(body["applied_state"], "ready");

    // A late `starting` report (rank regression) is refused, not 409.
    let (status, body) = post_json(
        &fixture.app,
        "/lifecycle",
        &fixture.token,
        &lifecycle(AgentLifecycle::Starting, "lc-3"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "downgrade body: {body}");
    assert_eq!(body["ok"], false);
    assert_eq!(body["applied_state"], "ready");

    let row = sqlx::query(
        "SELECT started_at IS NOT NULL AS started, ready_at IS NOT NULL AS ready
           FROM workspace_agents WHERE id = $1",
    )
    .bind(fixture.agent)
    .fetch_one(&fixture.pool)
    .await
    .expect("agent row");
    assert!(row.get::<bool, _>("started"), "starting stamps started_at");
    assert!(row.get::<bool, _>("ready"), "ready stamps ready_at");

    #[allow(clippy::items_after_statements)] // test helper kept at its use site
    async fn audit_count(pool: &PgPool, agent: Uuid) -> i64 {
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM audit_logs WHERE resource_id = $1 AND is_agent = TRUE",
        )
        .bind(agent.to_string())
        .fetch_one(pool)
        .await
        .expect("audit rows")
    }
    assert_eq!(
        audit_count(&fixture.pool, fixture.agent).await,
        2,
        "one row per applied transition"
    );

    // Idempotent replay of an applied key: ok, no additional mutation.
    let (status, body) = post_json(
        &fixture.app,
        "/lifecycle",
        &fixture.token,
        &lifecycle(AgentLifecycle::Ready, "lc-2"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "replay body: {body}");
    assert_eq!(body["ok"], true);
    assert_eq!(
        audit_count(&fixture.pool, fixture.agent).await,
        2,
        "replayed key must not re-audit"
    );

    fixture.cleanup().await;
}

// ---------------------------------------------------------------------------
// Log sources and shipping
// ---------------------------------------------------------------------------

#[tokio::test]
async fn log_source_registration_is_idempotent_and_scoped() {
    let Some(fixture) = fixture("logsources").await else {
        return;
    };
    let source = LogSource {
        id: Uuid::now_v7().to_string(),
        display_name: "Startup".to_owned(),
        icon: "/icon.svg".to_owned(),
    };

    let (status, _) = post_json(&fixture.app, "/log-sources", &fixture.token, &source).await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = post_json(&fixture.app, "/log-sources", &fixture.token, &source).await;
    assert_eq!(status, StatusCode::OK, "idempotent re-create");

    let (status, body) = get(&fixture.app, "/log-sources", &fixture.token).await;
    assert_eq!(status, StatusCode::OK);
    let listed: LogSourcesResponse = serde_json::from_value(body).expect("sources DTO");
    assert_eq!(listed.sources.len(), 1);
    assert_eq!(listed.sources[0], source);

    // The foreign agent cannot claim the same id.
    let (status, _) = post_json(
        &fixture.app,
        "/log-sources",
        &fixture.foreign_token,
        &source,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "foreign source id");

    // And shipping to an unowned source is not-found.
    let (status, _) = post_json(
        &fixture.app,
        &format!("/logs/{}", source.id),
        &fixture.foreign_token,
        &LogBatchRequest {
            seq_from: 0,
            seq_len: 0,
            logs: Vec::new(),
        },
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "cross-agent log append");
    fixture.cleanup().await;
}

#[tokio::test]
async fn log_append_acks_expected_sequence_and_counts_length() {
    let Some(fixture) = fixture("logship").await else {
        return;
    };
    let source = LogSource {
        id: Uuid::now_v7().to_string(),
        display_name: "Startup".to_owned(),
        icon: String::new(),
    };
    let (status, _) = post_json(&fixture.app, "/log-sources", &fixture.token, &source).await;
    assert_eq!(status, StatusCode::OK);

    let path = format!("/logs/{}", source.id);
    let batch = LogBatchRequest {
        seq_from: 0,
        seq_len: 2,
        logs: vec![
            LogEntry {
                created_at: Utc::now(),
                level: LogLevel::Info,
                output: "hello".to_owned(),
            },
            LogEntry {
                created_at: Utc::now(),
                level: LogLevel::Error,
                output: "boom".to_owned(),
            },
        ],
    };
    let (status, body) = post_json(&fixture.app, &path, &fixture.token, &batch).await;
    assert_eq!(status, StatusCode::OK, "append body: {body}");
    let ack: LogBatchResponse = serde_json::from_value(body).expect("ack DTO");
    assert_eq!((ack.accepted, ack.next_seq), (2, 2));
    assert_eq!(ack.logs_length, 9, "hello + boom bytes stored");
    assert!(!ack.logs_overflowed);

    // A replayed batch keeps the agent's sequence invariant: validate_ack
    // requires exactly accepted == seq_len and next_seq == seq_from + seq_len.
    let (status, body) = post_json(&fixture.app, &path, &fixture.token, &batch).await;
    assert_eq!(status, StatusCode::OK, "replay body: {body}");
    let ack: LogBatchResponse = serde_json::from_value(body).expect("replay ack DTO");
    assert_eq!((ack.accepted, ack.next_seq), (2, 2));

    let rows = sqlx::query(
        "SELECT level::text AS level, output FROM workspace_agent_logs WHERE agent_id = $1 ORDER BY id",
    )
    .bind(fixture.agent)
    .fetch_all(&fixture.pool)
    .await
    .expect("log rows");
    assert_eq!(rows.len(), 4, "duplicates stored, never dropped silently");
    assert_eq!(rows[0].get::<String, _>("level"), "info");
    assert_eq!(rows[1].get::<String, _>("level"), "error");

    fixture.cleanup().await;
}

// ---------------------------------------------------------------------------
// Periodic reports
// ---------------------------------------------------------------------------

#[tokio::test]
async fn script_timings_are_idempotent_and_agent_scoped() {
    let Some(fixture) = fixture("timings").await else {
        return;
    };
    let timing = ScriptTiming {
        script_id: fixture.script.to_string(),
        stage: ScriptStage::Start,
        status: ScriptStatus::Ok,
        exit_code: Some(0),
        start: Utc::now(),
        end: Utc::now(),
    };
    let request = ScriptTimingsRequest {
        timings: vec![timing.clone()],
    };

    let (status, _) = post_json(&fixture.app, "/script-timings", &fixture.token, &request).await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = post_json(&fixture.app, "/script-timings", &fixture.token, &request).await;
    assert_eq!(status, StatusCode::OK, "replay must stay 200");

    // A timing for a script the agent does not own is skipped silently.
    let (status, _) = post_json(
        &fixture.app,
        "/script-timings",
        &fixture.foreign_token,
        &ScriptTimingsRequest {
            timings: vec![ScriptTiming {
                script_id: Uuid::now_v7().to_string(),
                ..timing.clone()
            }],
        },
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let count = sqlx::query_scalar::<_, i64>(
        "SELECT count(*) FROM workspace_agent_script_timings WHERE workspace_agent_script_id = $1",
    )
    .bind(fixture.script)
    .fetch_one(&fixture.pool)
    .await
    .expect("timing rows");
    assert_eq!(count, 1, "exactly one row per (script, start)");

    fixture.cleanup().await;
}

#[tokio::test]
async fn metadata_latest_value_wins_per_key() {
    let Some(fixture) = fixture("metadata").await else {
        return;
    };
    let report = |value: &str| MetadataRequest {
        metadata: vec![MetadataReport {
            key: "day".to_owned(),
            collected_at: Utc::now(),
            age_ms: 0,
            value: Some(value.to_owned()),
            error: None,
        }],
    };

    let (status, _) = post_json(&fixture.app, "/metadata", &fixture.token, &report("monday")).await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = post_json(
        &fixture.app,
        "/metadata",
        &fixture.token,
        &report("tuesday"),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let value: String = sqlx::query_scalar(
        "SELECT value FROM workspace_agent_metadata WHERE agent_id = $1 AND key = 'day'",
    )
    .bind(fixture.agent)
    .fetch_one(&fixture.pool)
    .await
    .expect("metadata row");
    assert_eq!(value, "tuesday");
    fixture.cleanup().await;
}

#[tokio::test]
async fn app_health_updates_only_owned_apps() {
    let Some(fixture) = fixture("apphealth").await else {
        return;
    };
    let report = |app_id: Uuid| AppHealthRequest {
        healths: vec![AppHealthReport {
            app_id: app_id.to_string(),
            health: AppHealth::Healthy,
            reason: None,
        }],
    };

    let (status, _) = post_json(
        &fixture.app,
        "/app-health",
        &fixture.token,
        &report(fixture.app_id),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let health: String = sqlx::query_scalar("SELECT health FROM workspace_apps WHERE id = $1")
        .bind(fixture.app_id)
        .fetch_one(&fixture.pool)
        .await
        .expect("app row");
    assert_eq!(health, "healthy");

    // The foreign agent's app is invisible to this token.
    let (status, _) = post_json(
        &fixture.app,
        "/app-health",
        &fixture.token,
        &report(fixture.foreign_app),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "foreign app id");
    let foreign_health: String =
        sqlx::query_scalar("SELECT health FROM workspace_apps WHERE id = $1")
            .bind(fixture.foreign_app)
            .fetch_one(&fixture.pool)
            .await
            .expect("foreign app row");
    assert_eq!(foreign_health, "disabled", "rejected report left no trace");

    fixture.cleanup().await;
}

#[tokio::test]
async fn connections_normalize_terminal_and_close_rows() {
    let Some(fixture) = fixture("connections").await else {
        return;
    };
    let event_id = Uuid::now_v7();
    let event = ConnectionEvent {
        id: event_id.to_string(),
        action: "connect".to_owned(),
        method: "terminal".to_owned(),
        app_name: String::new(),
        ip: String::new(),
        status_code: 101,
        reason: None,
        client_session_id: Uuid::now_v7().to_string(),
        rx_bytes: None,
        tx_bytes: None,
        timestamp: Utc::now(),
    };

    let (status, _) = post_json(
        &fixture.app,
        "/connections",
        &fixture.token,
        &ConnectionEventsRequest {
            events: vec![
                event.clone(),
                // Unknown methods are skipped without failing the batch.
                ConnectionEvent {
                    method: "teleport".to_owned(),
                    ..event.clone()
                },
            ],
        },
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let row = sqlx::query("SELECT method, ip IS NULL AS no_ip FROM connection_logs WHERE id = $1")
        .bind(event_id)
        .fetch_one(&fixture.pool)
        .await
        .expect("connection row");
    assert_eq!(
        row.get::<String, _>("method"),
        "reconnecting_pty",
        "terminal normalizes onto the DDL vocabulary"
    );
    assert!(row.get::<bool, _>("no_ip"), "empty ip stores NULL");

    let (status, _) = post_json(
        &fixture.app,
        "/connections",
        &fixture.token,
        &ConnectionEventsRequest {
            events: vec![ConnectionEvent {
                action: "close".to_owned(),
                reason: Some("detached".to_owned()),
                status_code: 0,
                rx_bytes: Some(10),
                tx_bytes: Some(20),
                ..event
            }],
        },
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let closed: bool = sqlx::query_scalar(
        "SELECT disconnect_reason = 'detached' AND rx_bytes = 10 FROM connection_logs WHERE id = $1",
    )
    .bind(event_id)
    .fetch_one(&fixture.pool)
    .await
    .expect("closed row");
    assert!(closed, "close event annotates the connect row");

    fixture.cleanup().await;
}

// ---------------------------------------------------------------------------
// Fixture plumbing
// ---------------------------------------------------------------------------

fn entry(seq: u32, root_key: [u8; 32], deletes_at: Option<DateTime<Utc>>) -> RingEntry {
    RingEntry {
        seq,
        root_key,
        deletes_at,
    }
}

impl Fixture {
    async fn cleanup(self) {
        drop(self.service);
        self.pool.close().await;
        self.db.destroy().await.expect("drop test database");
    }
}
