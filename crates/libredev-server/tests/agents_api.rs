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
use libredev_crypto::envelope::Keyring as EnvelopeKeyring;
use libredev_db::{FreshDb, MigrateDirection, TestPg, bundled_migrations, migrate};
use libredev_proto::provisioner::v1 as pb;
use libredev_server::agents::{AgentService, EphemeralKeyRing, KeyRing, RingEntry};
use libredev_server::builds::{BuildProjector, PepperedAgentTokenHasher};
use libredev_server::secrets::{
    CreateVaultSecret, DeliveryPolicy, PutWorkspaceSecret, SecretAccess, SecretText,
    SecretsBudgets, SecretsError, SecretsService, UpdateVaultSecret, VaultScope,
    WorkspaceSecretSource,
};
use libredev_server::shutdown::NoopRegistry;
use libredev_server::{AppState, ServerOptions, agents};
use prost::Message as _;
use serde_json::{Value, json};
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
    secrets: Arc<SecretsService>,
    app: Router,
    // Owned agent context.
    agent: Uuid,
    build: Uuid,
    organization: Uuid,
    owner: Uuid,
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
    let secrets = Arc::new(SecretsService::new(
        pool.clone(),
        EnvelopeKeyring::new(1, [0x51; 32]),
        SecretsBudgets::default(),
        DeliveryPolicy::default(),
    ));
    let mut state = AppState::with_options(
        libredev_config::Deployment::default(),
        ServerOptions::default(),
        Some(pool.clone()),
        Arc::new(NoopRegistry),
    );
    state.secrets = Some(secrets.clone());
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
    let access =
        SecretAccess::for_organizations(chain.owner, [chain.organization].into_iter().collect());
    secrets
        .put_workspace_secret(
            &access,
            chain.workspace,
            chain.build,
            PutWorkspaceSecret {
                name: "GH_TOKEN".to_owned(),
                value: SecretText::new("gh-secret"),
                env_name: "GH_TOKEN".to_owned(),
                file_path: String::new(),
                ephemeral: false,
                source: WorkspaceSecretSource::Request,
            },
        )
        .await
        .expect("seal manifest secret");

    Some(Fixture {
        _pg: pg,
        db,
        pool,
        service,
        secrets,
        app,
        agent: chain.agent,
        build: chain.build,
        organization: chain.organization,
        owner: chain.owner,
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
    organization: Uuid,
    owner: Uuid,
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
        organization: org,
        owner: user,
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
}

/// Seeds a complete, independent `org -> user -> template -> build -> agent`
/// chain in a second organization. Returns `(organization, owner, agent,
/// build)` so cross-organization tuple probes exercise real rows rather than
/// random uuids. Static statements with bound ids only; the agent token hash
/// is opaque bytes because manifest verification checks the relational tuple,
/// not the credential.
async fn seed_foreign_chain(
    pool: &PgPool,
    org_name: &str,
    username: &str,
) -> (Uuid, Uuid, Uuid, Uuid) {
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

    sqlx::query("INSERT INTO organizations (id, name) VALUES ($1, $2)")
        .bind(org)
        .bind(org_name)
        .execute(pool)
        .await
        .expect("seed foreign organization");
    sqlx::query(
        "INSERT INTO users (id, username, email, name, status) \
         VALUES ($1, $2, $3, $2, 'active')",
    )
    .bind(user)
    .bind(username)
    .bind(format!("{username}@example.com"))
    .execute(pool)
    .await
    .expect("seed foreign user");
    sqlx::query(
        "INSERT INTO templates (id, organization_id, name, provisioner, created_by) \
         VALUES ($1, $2, 'foreign-template', 'terraform', $3)",
    )
    .bind(template)
    .bind(org)
    .bind(user)
    .execute(pool)
    .await
    .expect("seed foreign template");
    sqlx::query(
        "INSERT INTO provisioner_jobs (id, organization_id, initiator_id, job_type, provisioner, input) \
         VALUES ($1, $2, $3, 'template_version_import', 'terraform', '{}')",
    )
    .bind(import_job)
    .bind(org)
    .bind(user)
    .execute(pool)
    .await
    .expect("seed foreign import job");
    sqlx::query(
        "INSERT INTO template_versions (id, template_id, organization_id, name, created_by, import_job_id) \
         VALUES ($1, $2, $3, 'v1', $4, $5)",
    )
    .bind(version)
    .bind(template)
    .bind(org)
    .bind(user)
    .bind(import_job)
    .execute(pool)
    .await
    .expect("seed foreign version");
    sqlx::query(
        "INSERT INTO workspaces (id, organization_id, owner_id, template_id, name) \
         VALUES ($1, $2, $3, $4, 'foreign-ws')",
    )
    .bind(workspace)
    .bind(org)
    .bind(user)
    .bind(template)
    .execute(pool)
    .await
    .expect("seed foreign workspace");
    sqlx::query(
        "INSERT INTO provisioner_jobs (id, organization_id, initiator_id, job_type, provisioner, input) \
         VALUES ($1, $2, $3, 'workspace_build', 'terraform', '{}')",
    )
    .bind(build_job)
    .bind(org)
    .bind(user)
    .execute(pool)
    .await
    .expect("seed foreign build job");
    sqlx::query(
        "INSERT INTO workspace_builds (id, workspace_id, template_version_id, build_number, transition, initiator_id, job_id) \
         VALUES ($1, $2, $3, 1, 'start', $4, $5)",
    )
    .bind(build)
    .bind(workspace)
    .bind(version)
    .bind(user)
    .bind(build_job)
    .execute(pool)
    .await
    .expect("seed foreign build");
    sqlx::query(
        "INSERT INTO workspace_resources (id, job_id, transition, type, name) \
         VALUES ($1, $2, 'start', 'docker_container', 'foreign-dev')",
    )
    .bind(resource)
    .bind(build_job)
    .execute(pool)
    .await
    .expect("seed foreign resource");
    sqlx::query(
        "INSERT INTO workspace_agents (id, resource_id, name, auth_token_hash, architecture, operating_system) \
         VALUES ($1, $2, 'foreign-org-agent', $3, 'unknown', 'linux')",
    )
    .bind(agent)
    .bind(resource)
    .bind(vec![0xABu8; 32])
    .execute(pool)
    .await
    .expect("seed foreign agent");

    (org, user, agent, build)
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
                rx_packets: 11,
                tx_packets: 22,
                connection_median_latency_ms: 4.5,
                connections_by_protocol: std::collections::BTreeMap::from([
                    ("tailscale".to_owned(), 2),
                    ("direct".to_owned(), 1),
                ]),
                apps_session_count: std::collections::BTreeMap::from([(
                    "localhost:9000".to_owned(),
                    2,
                )]),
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

    // Field preservation: packets, the connection-latency median, and the
    // per-app session map must land in their columns, not be dropped.
    let row = sqlx::query(
        "SELECT rx_packets, tx_packets, latency_ms, apps_session_count::text AS apps \
           FROM agent_stats WHERE agent_id = $1",
    )
    .bind(fixture.agent)
    .fetch_one(&fixture.pool)
    .await
    .expect("stats telemetry row");
    assert_eq!(row.get::<i64, _>("rx_packets"), 11);
    assert_eq!(row.get::<i64, _>("tx_packets"), 22);
    assert!((row.get::<f32, _>("latency_ms") - 4.5).abs() < f32::EPSILON);
    let apps: String = row.get("apps");
    let apps: serde_json::Value = serde_json::from_str(&apps).expect("apps map json");
    assert_eq!(
        apps.get("localhost:9000")
            .and_then(serde_json::Value::as_u64),
        Some(2),
        "per-app session counts persisted: {apps}"
    );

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
    let manifest: Manifest = serde_json::from_value(body.clone()).expect("manifest DTO");
    let stored: String = sqlx::query_scalar(
        "SELECT s.value FROM workspace_secrets s \
         JOIN workspace_builds wb ON wb.id = s.workspace_build_id \
         JOIN workspace_resources r ON r.job_id = wb.job_id \
         JOIN workspace_agents a ON a.resource_id = r.id \
         WHERE a.id = $1 AND s.name = 'GH_TOKEN'",
    )
    .bind(fixture.agent)
    .fetch_one(&fixture.pool)
    .await
    .expect("stored ciphertext");
    assert_ne!(stored, "gh-secret");
    assert!(
        !body.to_string().contains(&stored),
        "manifest must contain decrypted plaintext, never envelope ciphertext"
    );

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

#[tokio::test]
async fn manifest_round_trips_projected_template_configuration() {
    let Some(fixture) = fixture("manifest-template-projection").await else {
        return;
    };
    let job_id: Uuid = sqlx::query_scalar("SELECT job_id FROM workspace_builds WHERE id = $1")
        .bind(fixture.build)
        .fetch_one(&fixture.pool)
        .await
        .expect("build job");
    let resource_id: Uuid =
        sqlx::query_scalar("SELECT resource_id FROM workspace_agents WHERE id = $1")
            .bind(fixture.agent)
            .fetch_one(&fixture.pool)
            .await
            .expect("agent resource");
    let clone_id = Uuid::now_v7();
    let build_script_id = Uuid::now_v7();
    let state = json!({
        "version": 4,
        "resources": [{
            "mode": "managed",
            "type": "libredev_agent",
            "name": "agent-a",
            "instances": [{
                "attributes": {
                    "id": fixture.agent.to_string(),
                    "name": "agent-a",
                    "token": fixture.token.as_str(),
                }
            }]
        }]
    })
    .to_string()
    .into_bytes();
    let completed = pb::CompletedWorkspaceBuild {
        state,
        resources: vec![pb::Resource {
            id: resource_id.to_string(),
            name: "dev".into(),
            r#type: "docker_container".into(),
            metadata: vec![
                pb::ResourceMetadata {
                    key: "visible".into(),
                    value: "yes".into(),
                    ..Default::default()
                },
                pb::ResourceMetadata {
                    key: "secret".into(),
                    value: "hunter2".into(),
                    sensitive: true,
                    ..Default::default()
                },
                pb::ResourceMetadata {
                    key: "null".into(),
                    is_null: true,
                    ..Default::default()
                },
            ],
            agents: vec![pb::Agent {
                id: fixture.agent.to_string(),
                name: "agent-a".into(),
                resource_id: resource_id.to_string(),
                arch: "amd64".into(),
                operating_system: "linux".into(),
                env: std::collections::HashMap::from([("DIRECT".into(), "agent".into())]),
                extra_envs: vec![
                    pb::Env {
                        name: "PATH".into(),
                        value: "/one".into(),
                        ..Default::default()
                    },
                    pb::Env {
                        name: "PATH".into(),
                        value: "/two".into(),
                        merge_strategy: "prepend".into(),
                    },
                    pb::Env {
                        name: "DIRECT".into(),
                        value: "extra".into(),
                        ..Default::default()
                    },
                ],
                metadata: vec![pb::AgentMetadata {
                    key: "commit".into(),
                    display_name: "Commit".into(),
                    script: "git rev-parse HEAD".into(),
                    interval: 15,
                    timeout: 3,
                    order: 2,
                    ..Default::default()
                }],
                resource_metadata: vec![pb::ResourceMetadata {
                    key: "agent_note".into(),
                    value: "present".into(),
                    ..Default::default()
                }],
                scripts: vec![
                    pb::Script {
                        id: clone_id.to_string(),
                        display_name: "Clone".into(),
                        script: "git clone https://example.test/repo".into(),
                        run_on_start: true,
                        start_blocks_login: true,
                        timeout_seconds: 30,
                        log_path: "clone.log".into(),
                        resource_address: "coder_script.clone".into(),
                        ..Default::default()
                    },
                    pb::Script {
                        id: build_script_id.to_string(),
                        display_name: "Build".into(),
                        script: "make all".into(),
                        run_on_start: true,
                        timeout_seconds: 60,
                        log_file_path: "build.log".into(),
                        resource_address: "coder_script.build".into(),
                        dependencies: vec![pb::ScriptDependency {
                            prerequisite_resource_address: "coder_script.clone".into(),
                            requirement: pb::ScriptDependencyRequirement::Completion as i32,
                        }],
                        ..Default::default()
                    },
                ],
                ..Default::default()
            }],
            ..Default::default()
        }],
        ..Default::default()
    };
    let payload = pb::CompletedJob {
        job_id: job_id.to_string(),
        r#type: Some(pb::completed_job::Type::WorkspaceBuild(completed)),
    }
    .encode_to_vec();
    sqlx::query(
        "UPDATE provisioner_jobs
          SET started_at = COALESCE(started_at, now()), completed_at = now(),
              error = '', terminal_payload = $2
        WHERE id = $1",
    )
    .bind(job_id)
    .bind(&payload)
    .execute(&fixture.pool)
    .await
    .expect("terminalize protobuf completion");
    let projector = BuildProjector::new(
        fixture.pool.clone(),
        Arc::new(PepperedAgentTokenHasher::new(
            fixture.service.keyring.clone(),
        )),
    );
    assert!(
        projector
            .project_job(job_id)
            .await
            .expect("project completion")
    );

    let (status, body) = get(&fixture.app, "/manifest", &fixture.token).await;
    assert_eq!(status, StatusCode::OK, "manifest body: {body}");
    let manifest: Manifest = serde_json::from_value(body).expect("manifest DTO");
    assert_eq!(
        manifest
            .environment_variables
            .get("DIRECT")
            .map(String::as_str),
        Some("agent")
    );
    assert_eq!(
        manifest
            .environment_variables
            .get("PATH")
            .map(String::as_str),
        Some("/two:/one")
    );
    assert_eq!(manifest.metadata.len(), 1);
    assert_eq!(manifest.metadata[0].key, "commit");
    assert_eq!(manifest.metadata[0].interval_ms, 15_000);
    assert_eq!(manifest.metadata[0].timeout_ms, 3_000);
    let clone = manifest
        .scripts
        .iter()
        .find(|script| script.display_name == "Clone")
        .expect("projected clone script");
    assert_eq!(clone.script, "git clone https://example.test/repo");
    assert_eq!(clone.log_path, "clone.log");
    assert_eq!(clone.resource_address, "coder_script.clone");
    assert!(clone.run_on_start && clone.start_blocks_login);
    let build = manifest
        .scripts
        .iter()
        .find(|script| script.display_name == "Build")
        .expect("projected build script");
    assert_eq!(build.script, "make all");
    assert_eq!(build.log_path, "build.log");
    assert_eq!(build.timeout_ms, 60_000);
    assert_eq!(build.dependencies.len(), 1);
    assert_eq!(build.dependencies[0].resource_address, "coder_script.clone");
    assert_eq!(
        build.dependencies[0].requirement,
        libredev_agent_api::ScriptDependencyRequirement::Completion
    );
    let legacy = manifest
        .scripts
        .iter()
        .find(|script| script.display_name == "Setup")
        .expect("legacy script remains readable");
    assert!(!legacy.resource_address.is_empty());

    fixture.cleanup().await;
}

#[tokio::test]
async fn manifest_resolves_live_vault_secrets_and_honors_disable_and_delete() {
    let Some(fixture) = fixture("manifest-live-vault").await else {
        return;
    };
    let access = SecretAccess::for_organizations(
        fixture.owner,
        [fixture.organization].into_iter().collect(),
    );
    fixture
        .secrets
        .create_vault_secret(
            &access,
            CreateVaultSecret {
                organization_id: fixture.organization,
                name: "VAULT_ONLY".to_owned(),
                description: String::new(),
                scope: VaultScope::Owner,
                owner_id: Some(fixture.owner),
                workspace_id: None,
                env_name: "VAULT_ENV".to_owned(),
                file_path: String::new(),
                enabled: true,
                value: SecretText::new("vault-plaintext"),
                expires_at: None,
            },
        )
        .await
        .expect("create live vault secret");
    fixture
        .secrets
        .carry_forward_vault_secrets(&access, fixture.workspace, fixture.build)
        .await
        .expect("materialize a stale-copy test row");
    let carried_target: String = sqlx::query_scalar(
        "SELECT env_name FROM workspace_secrets \
         WHERE workspace_build_id = $1 AND name = 'VAULT_ONLY' AND source = 'carry_forward'",
    )
    .bind(fixture.build)
    .fetch_one(&fixture.pool)
    .await
    .expect("carried target");
    assert_eq!(carried_target, "VAULT_ENV");
    sqlx::query(
        "UPDATE workspace_secrets SET value = 'invalid-carried-ciphertext' \
         WHERE workspace_build_id = $1 AND name = 'VAULT_ONLY' AND source = 'carry_forward'",
    )
    .bind(fixture.build)
    .execute(&fixture.pool)
    .await
    .expect("corrupt the non-authoritative carried copy");

    let specs = fixture
        .secrets
        .manifest_specs_for_agent(&access, fixture.agent, fixture.build)
        .await
        .expect("live agent delivery");
    assert!(specs.iter().any(|spec| {
        spec.name == "VAULT_ENV" && spec.value == "vault-plaintext" && spec.file_path.is_empty()
    }));
    assert_eq!(
        specs
            .iter()
            .filter(|spec| spec.value == "vault-plaintext")
            .count(),
        1,
        "live and carried copies must not duplicate delivery"
    );

    fixture
        .secrets
        .update_vault_secret(
            &access,
            fixture.organization,
            "VAULT_ONLY",
            UpdateVaultSecret {
                enabled: Some(false),
                ..Default::default()
            },
        )
        .await
        .expect("disable vault secret");
    let specs = fixture
        .secrets
        .manifest_specs_for_agent(&access, fixture.agent, fixture.build)
        .await
        .expect("delivery after disable");
    assert!(
        specs.iter().all(|spec| spec.value != "vault-plaintext"),
        "a carried ciphertext copy must not resurrect a disabled secret"
    );

    fixture
        .secrets
        .delete_vault_secret(&access, fixture.organization, "VAULT_ONLY")
        .await
        .expect("delete vault secret");
    let specs = fixture
        .secrets
        .manifest_specs_for_agent(&access, fixture.agent, fixture.build)
        .await
        .expect("delivery after delete");
    assert!(specs.iter().all(|spec| spec.value != "vault-plaintext"));
    assert!(specs.iter().any(|spec| spec.value == "gh-secret"));
    fixture.cleanup().await;
}

#[tokio::test]
async fn manifest_delivery_refuses_an_agent_outside_the_build() {
    let Some(fixture) = fixture("manifest-wrong-agent").await else {
        return;
    };
    let access = SecretAccess::for_organizations(
        fixture.owner,
        [fixture.organization].into_iter().collect(),
    );
    let error = fixture
        .secrets
        .manifest_specs_for_agent(&access, Uuid::now_v7(), fixture.build)
        .await
        .expect_err("an unrelated agent must not decrypt this build's secrets");
    assert!(matches!(error, SecretsError::NotFound));

    let error = fixture
        .secrets
        .manifest_specs_for_agent(&access, fixture.agent, Uuid::now_v7())
        .await
        .expect_err("an agent must not decrypt a different build");
    assert!(matches!(error, SecretsError::NotFound));

    // A real agent on another organization's build fails closed too: the
    // organization membership set and the workspace-owner predicate are both
    // enforced in SQL before any ciphertext is read.
    let foreign = seed_foreign_chain(&fixture.pool, "other-org", "other-owner").await;
    let foreign_access =
        SecretAccess::for_organizations(foreign.1, [foreign.0].into_iter().collect());
    let error = fixture
        .secrets
        .manifest_specs_for_agent(&foreign_access, foreign.2, fixture.build)
        .await
        .expect_err("a foreign-org agent must not decrypt this organization's build");
    assert!(matches!(error, SecretsError::NotFound));

    // Same for its own agent/build tuple driven with the wrong organization.
    let error = fixture
        .secrets
        .manifest_specs_for_agent(&access, foreign.2, foreign.3)
        .await
        .expect_err("org-scoped access must not reach another org's agent tuple");
    assert!(matches!(error, SecretsError::NotFound));

    // A member of the right organization who is not the workspace owner also
    // fails: vault delivery is keyed to the workspace owner in the tuple.
    let member = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO users (id, username, email, status) \
         VALUES ($1, 'teammate', 'teammate@example.com', 'active')",
    )
    .bind(member)
    .execute(&fixture.pool)
    .await
    .expect("seed teammate");
    let member_access =
        SecretAccess::for_organizations(member, [fixture.organization].into_iter().collect());
    let error = fixture
        .secrets
        .manifest_specs_for_agent(&member_access, fixture.agent, fixture.build)
        .await
        .expect_err("a non-owner actor must not drive owner-keyed delivery");
    assert!(matches!(error, SecretsError::NotFound));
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
async fn log_append_stores_per_row_source_and_wakes_log_followers() {
    let Some(fixture) = fixture("logsource_attr").await else {
        return;
    };
    // A subscriber constructed before the write sees the wake the real
    // append handler publishes (in-memory hub fanout; the Postgres path
    // is the same publish seam on a transaction).
    let hub = libredev_server::realtime::RealtimeHub::in_memory(
        libredev_server::realtime::RealtimeOptions::default(),
    );
    let (wake_tx, mut log_wakes) = tokio::sync::mpsc::channel::<()>(8);
    let log_subscription = hub
        .pubsub()
        .subscribe(
            &libredev_server::realtime::topic::Topic::agent_logs(fixture.agent),
            libredev_server::realtime::pubsub::handler(move |_| {
                let wake_tx = wake_tx.clone();
                async move {
                    wake_tx.try_send(()).ok();
                }
            }),
        )
        .await
        .expect("subscribe agent logs");

    // Two registered sources; each shipped line must keep its own id.
    let startup = LogSource {
        id: Uuid::now_v7().to_string(),
        display_name: "Startup".to_owned(),
        icon: String::new(),
    };
    let init = LogSource {
        id: Uuid::now_v7().to_string(),
        display_name: "init".to_owned(),
        icon: String::new(),
    };
    for source in [&startup, &init] {
        let (status, _) = post_json(&fixture.app, "/log-sources", &fixture.token, source).await;
        assert_eq!(status, StatusCode::OK);
    }
    let batch = |output: &str| LogBatchRequest {
        seq_from: 0,
        seq_len: 1,
        logs: vec![LogEntry {
            created_at: Utc::now(),
            level: LogLevel::Info,
            output: output.to_owned(),
        }],
    };
    let (status, _) = post_json(
        &fixture.app,
        &format!("/logs/{}", startup.id),
        &fixture.token,
        &batch("from startup"),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = post_json(
        &fixture.app,
        &format!("/logs/{}", init.id),
        &fixture.token,
        &batch("from init"),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Per-row attribution lands in storage: each line carries the id of
    // the source it was appended through (migration 0047 column).
    let stored = sqlx::query(
        "SELECT output, log_source_id FROM workspace_agent_logs \
         WHERE agent_id = $1 ORDER BY id",
    )
    .bind(fixture.agent)
    .fetch_all(&fixture.pool)
    .await
    .expect("stored log rows");
    let rows: Vec<(String, Option<Uuid>)> = stored
        .iter()
        .map(|row| {
            use sqlx::Row as _;
            (row.get("output"), row.get("log_source_id"))
        })
        .collect();
    assert_eq!(
        rows,
        vec![
            ("from startup".to_owned(), Uuid::parse_str(&startup.id).ok()),
            ("from init".to_owned(), Uuid::parse_str(&init.id).ok()),
        ]
    );

    // One wake per non-empty append reaches the follower.
    for _ in 0..2 {
        tokio::time::timeout(std::time::Duration::from_secs(5), log_wakes.recv())
            .await
            .expect("follow wake delivered")
            .expect("channel open");
    }
    drop(log_subscription);

    // The metadata report publishes the metadata-watch wake from inside
    // its upsert transaction.
    let (wake_tx, mut meta_wakes) = tokio::sync::mpsc::channel::<()>(8);
    let meta_subscription = hub
        .pubsub()
        .subscribe(
            &libredev_server::realtime::topic::Topic::agent_metadata(fixture.agent),
            libredev_server::realtime::pubsub::handler(move |_| {
                let wake_tx = wake_tx.clone();
                async move {
                    wake_tx.try_send(()).ok();
                }
            }),
        )
        .await
        .expect("subscribe agent metadata");
    let (status, _) = post_json(
        &fixture.app,
        "/metadata",
        &fixture.token,
        &MetadataRequest {
            metadata: vec![MetadataReport {
                key: "gpu".to_owned(),
                collected_at: Utc::now(),
                age_ms: 0,
                value: Some("A100".to_owned()),
                error: None,
            }],
        },
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    tokio::time::timeout(std::time::Duration::from_secs(5), meta_wakes.recv())
        .await
        .expect("metadata watch wake delivered")
        .expect("channel open");
    drop(meta_subscription);
    fixture.cleanup().await;
}

#[tokio::test]
async fn log_rows_survive_a_server_restart_and_replays_are_stored() {
    let Some(fixture) = fixture("logrestart").await else {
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
    let batch = |seq_from: u64, output: &str| LogBatchRequest {
        seq_from,
        seq_len: 1,
        logs: vec![LogEntry {
            created_at: Utc::now(),
            level: LogLevel::Info,
            output: output.to_owned(),
        }],
    };
    let (status, _) = post_json(&fixture.app, &path, &fixture.token, &batch(0, "first")).await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = post_json(&fixture.app, &path, &fixture.token, &batch(1, "second")).await;
    assert_eq!(status, StatusCode::OK);

    // Simulate a server process restart: a fresh `AgentService` (the
    // per-source sequence high-water is in-process memory and dies with
    // it) and a fresh router over the same database. Rows are committed
    // storage (LOGGED since migration 0047), not process state.
    let pool = fixture.pool.clone();
    let service = Arc::new(AgentService::new(fixture.service.keyring.clone()));
    let restarted = Router::new()
        .nest("/api/v1", agents::agent_routes(service))
        .with_state(AppState::with_options(
            libredev_config::Deployment::default(),
            ServerOptions::default(),
            Some(pool.clone()),
            Arc::new(NoopRegistry),
        ));

    let stored: i64 =
        sqlx::query_scalar("SELECT count(*) FROM workspace_agent_logs WHERE agent_id = $1")
            .bind(fixture.agent)
            .fetch_one(&pool)
            .await
            .expect("row count");
    assert_eq!(stored, 2, "committed rows survive the restart");

    // The agent's journal replays from its own remembered sequence; the
    // restarted server lost its high-water, and the warn-and-store
    // contract says the batch still lands with the fixed ack shape
    // (a 400 here would wedge the agent's journal forever).
    let (status, body) = post_json(&restarted, &path, &fixture.token, &batch(0, "replayed")).await;
    assert_eq!(status, StatusCode::OK, "replay ack body: {body}");
    let ack: LogBatchResponse = serde_json::from_value(body).expect("ack DTO");
    assert_eq!((ack.accepted, ack.next_seq), (1, 1));

    let outputs: Vec<String> = sqlx::query_scalar(
        "SELECT output FROM workspace_agent_logs WHERE agent_id = $1 ORDER BY id",
    )
    .bind(fixture.agent)
    .fetch_all(&pool)
    .await
    .expect("stored outputs");
    assert_eq!(outputs, ["first", "second", "replayed"]);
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

    let row = sqlx::query(
        "SELECT method, ip IS NULL AS no_ip, user_id IS NULL AS unknown_user \
         FROM connection_logs WHERE id = $1",
    )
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
    assert!(
        row.get::<bool, _>("unknown_user"),
        "an uncorrelated terminal event must not borrow the workspace owner's identity"
    );

    // Replaying the identical connect batch is a no-op: one row per
    // connection id (2A's id-reuse contract, server side).
    let (status, _) = post_json(
        &fixture.app,
        "/connections",
        &fixture.token,
        &ConnectionEventsRequest {
            events: vec![event.clone()],
        },
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM connection_logs WHERE id = $1")
        .bind(event_id)
        .fetch_one(&fixture.pool)
        .await
        .expect("count");
    assert_eq!(rows, 1, "idempotent by connection id");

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

/// End-user attribution and destination contract (2C/2D):
/// - agent-reported rows never borrow the workspace owner;
/// - a session claimed by an authenticated server-side attach grant
///   attributes to that grant's user at insert time;
/// - a close self-heals attribution (grant landed late) and a destination
///   first seen on the close;
/// - `app_name` persists as `destination`, uncorrelated rows stay NULL.
#[tokio::test]
async fn connections_attribute_users_only_from_server_side_grants() {
    let Some(fixture) = fixture("connections-attr").await else {
        return;
    };
    // Attribution to the owner alone could hide a silent owner-fallback
    // regression, so grants here bind a different, seeded user.
    let member = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO users (id, username, email, name, status)
         VALUES ($1, 'member', 'member@example.com', 'member', 'active')",
    )
    .bind(member)
    .execute(&fixture.pool)
    .await
    .expect("seed member");
    let grant = |session: String, user: Uuid| {
        sqlx::query(
            "INSERT INTO connection_log_attributions
                (agent_id, client_session_id, user_id, organization_id, workspace_id)
             VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(fixture.agent)
        .bind(session)
        .bind(user)
        .bind(fixture.organization)
        .bind(fixture.workspace)
        .execute(&fixture.pool)
    };

    // One batch, three futures: unattributed forward (stays unknown),
    // granted terminal (attributes at insert), ungranted terminal that is
    // granted only before its close (self-heal).
    let forward_id = Uuid::now_v7();
    let granted_id = Uuid::now_v7();
    let healed_id = Uuid::now_v7();
    let granted_session = Uuid::now_v7().to_string();
    let healed_session = Uuid::now_v7().to_string();
    let connect = |id: Uuid, session: String, method: &str, app: &str| ConnectionEvent {
        id: id.to_string(),
        action: "connect".to_owned(),
        method: method.to_owned(),
        app_name: app.to_owned(),
        ip: String::new(),
        status_code: 101,
        reason: None,
        client_session_id: session,
        rx_bytes: None,
        tx_bytes: None,
        timestamp: Utc::now(),
    };
    grant(granted_session.clone(), member)
        .await
        .expect("seed grant");
    let (status, _) = post_json(
        &fixture.app,
        "/connections",
        &fixture.token,
        &ConnectionEventsRequest {
            events: vec![
                connect(forward_id, "sess-fwd".to_owned(), "port_forwarding", "127.0.0.1:5432"),
                connect(granted_id, granted_session.clone(), "terminal", "echo"),
                connect(healed_id, healed_session.clone(), "terminal", ""),
            ],
        },
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let forward_row = sqlx::query("SELECT user_id, destination FROM connection_logs WHERE id = $1")
        .bind(forward_id)
        .fetch_one(&fixture.pool)
        .await
        .expect("forward row");
    assert_eq!(
        forward_row.get::<Option<Uuid>, _>("user_id"),
        None,
        "no grant, no end user — never the owner"
    );
    assert_eq!(
        forward_row
            .get::<Option<String>, _>("destination")
            .as_deref(),
        Some("127.0.0.1:5432"),
        "app_name persists as the destination column"
    );

    let granted_user: Option<Uuid> =
        sqlx::query_scalar("SELECT user_id FROM connection_logs WHERE id = $1")
            .bind(granted_id)
            .fetch_one(&fixture.pool)
            .await
            .expect("granted row");
    assert_eq!(granted_user, Some(member), "insert-time grant correlation");

    // Late grant + close: the close self-heals user_id and carries a
    // destination the connect did not have.
    grant(healed_session.clone(), member)
        .await
        .expect("seed late grant");
    let (status, _) = post_json(
        &fixture.app,
        "/connections",
        &fixture.token,
        &ConnectionEventsRequest {
            events: vec![ConnectionEvent {
                action: "disconnect".to_owned(),
                reason: Some("pty exited".to_owned()),
                status_code: 0,
                rx_bytes: Some(5),
                tx_bytes: Some(9),
                app_name: "echo".to_owned(),
                ..connect(healed_id, healed_session, "terminal", "")
            }],
        },
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let row = sqlx::query(
        "SELECT user_id, destination, disconnect_reason, rx_bytes, tx_bytes \
         FROM connection_logs WHERE id = $1",
    )
    .bind(healed_id)
    .fetch_one(&fixture.pool)
    .await
    .expect("healed row");
    assert_eq!(
        row.get::<Option<Uuid>, _>("user_id"),
        Some(member),
        "close repairs attribution when the grant landed after the connect"
    );
    assert_eq!(
        row.get::<Option<String>, _>("destination").as_deref(),
        Some("echo"),
        "a destination first seen on the close is kept"
    );
    assert_eq!(row.get::<Option<String>, _>("disconnect_reason").as_deref(), Some("pty exited"));
    assert_eq!(row.get::<Option<i64>, _>("rx_bytes"), Some(5));
    assert_eq!(row.get::<Option<i64>, _>("tx_bytes"), Some(9));

    // A close keyed by an id that never connected must not materialize a
    // row (the warning path), keeping close-once meaningful.
    let (status, _) = post_json(
        &fixture.app,
        "/connections",
        &fixture.token,
        &ConnectionEventsRequest {
            events: vec![ConnectionEvent {
                action: "disconnect".to_owned(),
                ..connect(Uuid::now_v7(), "ghost".to_owned(), "terminal", "")
            }],
        },
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM connection_logs WHERE client_session_id = 'ghost'")
        .fetch_one(&fixture.pool)
        .await
        .expect("count");
    assert_eq!(rows, 0, "a close without its connect creates nothing");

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

/// Full round-trip of declared probe headers (spec 07 "App health"):
/// `workspace_apps.headers` -> `GET /manifest` (clamped to the wire bounds,
/// `Debug`-redacted) -> the real agent prober attaches them to the actual
/// HTTP request. Values must never appear in `Debug`/log renderings or in
/// anything the prober reports back toward the dashboard.
#[tokio::test]
async fn manifest_delivers_probe_headers_to_the_agent_prober() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let Some(fixture) = fixture("healthcheck-headers").await else {
        return;
    };

    // Capture endpoint: answers 200 forever and records each raw request
    // head, exactly what a health-gated app would see.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("capture bind");
    let probe_url = format!(
        "http://{}/healthz",
        listener.local_addr().expect("capture addr")
    );
    let seen: Arc<std::sync::Mutex<Vec<String>>> = Arc::default();
    let capture = {
        let seen = Arc::clone(&seen);
        tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    return;
                };
                let mut buffer = [0_u8; 8192];
                let read = socket.read(&mut buffer).await.unwrap_or(0);
                seen.lock()
                    .expect("capture lock")
                    .push(String::from_utf8_lossy(&buffer[..read]).into_owned());
                let _ = socket
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .await;
            }
        })
    };

    // Eighteen legitimate names exceed MAX_HEALTHCHECK_HEADERS (16), so the
    // manifest build must clamp; the malformed pair must never leave the DB.
    let mut declared = serde_json::Map::new();
    for index in 0..18 {
        declared.insert(format!("X-H{index:02}"), json!("ok"));
    }
    declared.insert("Authorization".into(), json!("Basic cHJvYmUtc2VjcmV0"));
    declared.insert("bad name".into(), json!("must-not-ship"));
    sqlx::query(
        "UPDATE workspace_apps
            SET healthcheck_url = $2,
                healthcheck_interval = make_interval(secs => 0.2),
                healthcheck_threshold = 1,
                headers = $3
          WHERE agent_id = $1 AND slug = 'vscode'",
    )
    .bind(fixture.agent)
    .bind(&probe_url)
    .bind(Value::Object(declared))
    .execute(&fixture.pool)
    .await
    .expect("declare probe headers");

    let (status, body) = get(&fixture.app, "/manifest", &fixture.token).await;
    assert_eq!(status, StatusCode::OK, "manifest body: {body}");
    let manifest: Manifest = serde_json::from_value(body.clone()).expect("manifest DTO");
    let healthcheck = manifest.apps[0]
        .healthcheck
        .clone()
        .expect("vscode declares a healthcheck");
    assert_eq!(healthcheck.url, probe_url);
    assert_eq!(
        healthcheck.headers.len(),
        libredev_agent_api::MAX_HEALTHCHECK_HEADERS,
        "the manifest clamps the overflow: {:?}",
        healthcheck.headers.keys().collect::<Vec<_>>()
    );
    assert_eq!(
        healthcheck.headers["Authorization"],
        "Basic cHJvYmUtc2VjcmV0"
    );
    assert!(!healthcheck.headers.contains_key("bad name"));
    assert!(!healthcheck.headers.contains_key("X-H15"));
    // The credential rides the authenticated manifest body (the agent needs
    // it to probe)...
    assert!(
        body.to_string().contains("cHJvYmUtc2VjcmV0"),
        "the manifest must deliver the declared headers"
    );
    // ...but never any Debug/log rendering of the DTOs.
    assert!(
        !format!("{manifest:?}").contains("cHJvYmUtc2VjcmV0"),
        "manifest Debug must redact header values"
    );

    // Drive the real agent prober with the parsed manifest.
    let sink: Arc<std::sync::Mutex<Vec<AppHealthRequest>>> = Arc::default();
    let api: Arc<dyn libredev_agent::AgentApi> = Arc::new(HealthRecorder {
        requests: Arc::clone(&sink),
    });
    let recorded = move || {
        sink.lock()
            .expect("reports lock")
            .iter()
            .flat_map(|request| request.healths.clone())
            .collect::<Vec<AppHealthReport>>()
    };
    let client = reqwest::Client::builder()
        .no_proxy()
        .build()
        .expect("probe client");
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let prober = tokio::spawn(libredev_agent::apphealth::run(
        api,
        client,
        manifest.apps.clone(),
        stop_rx,
    ));

    let app_id = manifest.apps[0].id.clone();
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        loop {
            let reports = recorded();
            if reports
                .iter()
                .any(|report| report.app_id == app_id && report.health == AppHealth::Healthy)
            {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the prober reports the headered probe healthy");
    let _ = stop_tx.send(true);
    let _ = prober.await;
    capture.abort();

    let requests = seen.lock().expect("capture lock").clone();
    assert!(!requests.is_empty(), "the prober must hit the app");
    let first = &requests[0];
    assert!(
        first.contains("authorization: Basic cHJvYmUtc2VjcmV0"),
        "the probe carries the declared credential: {first}"
    );
    assert!(
        first.contains("x-h00: ok") && first.contains("x-h14: ok"),
        "every clamped header rides the probe: {first}"
    );
    assert!(
        !first.contains("x-h15"),
        "the truncated names are gone: {first}"
    );
    assert!(
        !first.contains("must-not-ship") && !first.contains("bad name"),
        "the malformed pair never ships: {first}"
    );

    // Nothing the prober reports back toward the dashboard carries headers
    // or their values: reports are state + reason only.
    let reports = recorded();
    assert!(
        reports.iter().all(|report| report.reason.is_none()),
        "clean probes stay reasonless: {reports:?}"
    );
    let rendered = format!("{reports:?}");
    assert!(
        !rendered.contains("cHJvYmUtc2VjcmV0") && !rendered.contains("must-not-ship"),
        "reports must stay secret-free: {rendered}"
    );

    fixture.cleanup().await;
}

/// Records only the app-health traffic; every other control call is
/// unreachable for the health prober under test.
struct HealthRecorder {
    requests: Arc<std::sync::Mutex<Vec<AppHealthRequest>>>,
}

type RecorderResult<T> = std::result::Result<T, libredev_agent::ApiError>;

#[async_trait::async_trait]
impl libredev_agent::AgentApi for HealthRecorder {
    async fn hello(&self, _req: HelloRequest) -> RecorderResult<HelloResponse> {
        Err(libredev_agent::ApiError::Transport("unused".into()))
    }
    async fn manifest(&self) -> RecorderResult<Manifest> {
        Err(libredev_agent::ApiError::Transport("unused".into()))
    }
    async fn startup(
        &self,
        _req: libredev_agent_api::StartupRequest,
    ) -> RecorderResult<libredev_agent_api::Ack> {
        Err(libredev_agent::ApiError::Transport("unused".into()))
    }
    async fn heartbeat(
        &self,
        _req: HeartbeatRequest,
    ) -> RecorderResult<libredev_agent_api::HeartbeatResponse> {
        Err(libredev_agent::ApiError::Transport("unused".into()))
    }
    async fn lifecycle(
        &self,
        _req: LifecycleRequest,
    ) -> RecorderResult<libredev_agent_api::LifecycleResponse> {
        Err(libredev_agent::ApiError::Transport("unused".into()))
    }
    async fn log_sources(&self) -> RecorderResult<LogSourcesResponse> {
        Err(libredev_agent::ApiError::Transport("unused".into()))
    }
    async fn create_log_source(&self, source: LogSource) -> RecorderResult<LogSource> {
        Ok(source)
    }
    async fn send_logs(
        &self,
        _source_id: &str,
        _req: LogBatchRequest,
    ) -> RecorderResult<LogBatchResponse> {
        Err(libredev_agent::ApiError::Transport("unused".into()))
    }
    async fn script_timings(
        &self,
        _req: ScriptTimingsRequest,
    ) -> RecorderResult<libredev_agent_api::Ack> {
        Err(libredev_agent::ApiError::Transport("unused".into()))
    }
    async fn metadata(&self, _req: MetadataRequest) -> RecorderResult<libredev_agent_api::Ack> {
        Err(libredev_agent::ApiError::Transport("unused".into()))
    }
    async fn app_health(&self, req: AppHealthRequest) -> RecorderResult<libredev_agent_api::Ack> {
        self.requests.lock().expect("reports lock").push(req);
        Ok(libredev_agent_api::Ack::ok())
    }
    async fn stats(&self, _req: StatsRequest) -> RecorderResult<StatsResponse> {
        Err(libredev_agent::ApiError::Transport("unused".into()))
    }
    async fn connections(
        &self,
        _req: ConnectionEventsRequest,
    ) -> RecorderResult<libredev_agent_api::Ack> {
        Err(libredev_agent::ApiError::Transport("unused".into()))
    }
    async fn secrets_ack(
        &self,
        _req: libredev_agent_api::SecretsAckRequest,
    ) -> RecorderResult<libredev_agent_api::Ack> {
        Err(libredev_agent::ApiError::Transport("unused".into()))
    }
    async fn close(&self, _req: CloseRequest) -> RecorderResult<libredev_agent_api::Ack> {
        Err(libredev_agent::ApiError::Transport("unused".into()))
    }
}
