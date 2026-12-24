//! Real-PostgreSQL tests for the agent resource-statistics pipeline (0056):
//! ingest through `POST /api/v1/agent/stats`, reads through the authorized
//! `GET /api/v1/agents/{agent_id}` detail projection, and the metadata
//! collector-failure projection through `POST /api/v1/agent/metadata` +
//! the same detail read.
//!
//! Coverage:
//! - sample identity/time/tenant isolation (token-scoped owner/agent/
//!   workspace/template stamps, server-clock time, cross-agent isolation);
//! - current + bounded recent read paths (newest-first, recency-window
//!   bound, honest no-data absence);
//! - retention boundary (the ingest-path sweep prunes strictly-older rows
//!   and keeps inside-horizon rows at safe offsets around the 24 h edge);
//! - workspace-read RBAC on the detail read that carries the projection;
//! - sanitized metadata-error projection (failure lands as last-good value
//!   + non-empty single-line error, success clears it) instead of the old
//!   empty success-looking row.
//!
//! Run with: `cargo test -p libredev-server --test agent_resource_stats_pg`
//! (skips when Postgres is unavailable). NOT EXECUTED at authoring time —
//! see `reports/resource-statistics-pipeline.md` for the validation handoff.

use std::sync::Arc;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::Request;
use axum::http::{Method, StatusCode, header};
use chrono::Utc;
use libredev_agent_api::{
    HelloRequest, HelloResponse, MetadataReport, MetadataRequest, StatsReport, StatsRequest,
};
use libredev_agent_token::AgentToken;
use libredev_db::{FreshDb, MigrateDirection, TestPg, bundled_migrations, migrate};
use libredev_server::agents::{AgentService, EphemeralKeyRing, KeyRing, agent_detail_routes};
use libredev_server::authn::AuthService;
use libredev_server::authn::passwords::{Argon2Params, PasswordHasher};
use libredev_server::authn::store::{
    Amr, AuthMethod, AuthStore, InMemoryAuthStore, Role,
};
use libredev_server::authn::tokens::TokenHasher;
use libredev_server::authorization::invalidate_role_cache;
use libredev_server::{AppState, agents};
use serde_json::Value;
use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;
use tower::ServiceExt;
use uuid::Uuid;

struct Fixture {
    _pg: TestPg,
    fresh: FreshDb,
    pool: PgPool,
    app: Router,
    // Session principals (detail reads).
    owner: String,
    peer: String,
    outsider: String,
    peer_id: Uuid,
    org_a: Uuid,
    // Relational identities.
    owner_id: Uuid,
    workspace: Uuid,
    template: Uuid,
    // Agent A (primary) and agent B (same build, for isolation).
    agent: Uuid,
    agent_token: String,
    agent_b: Uuid,
    agent_b_token: String,
}

impl Fixture {
    async fn start(tag: &str) -> Option<Self> {
        let Some(pg) = TestPg::start_or_skip()
            .await
            .expect("classify test Postgres availability")
        else {
            eprintln!("SKIP {tag}: Postgres is unavailable");
            return None;
        };
        let fresh = pg.fresh_db(tag).await.expect("fresh database");
        let pool = PgPoolOptions::new()
            .max_connections(12)
            .connect(&fresh.url)
            .await
            .expect("connect pool");
        let migrations = bundled_migrations().expect("load migrations");
        let outcome = migrate(&pool, &migrations, MigrateDirection::Up)
            .await
            .expect("migrate");
        assert_eq!(outcome.applied.len(), migrations.len());

        // Session auth for the detail route.
        let config = libredev_config::Deployment::default();
        let auth_store = Arc::new(InMemoryAuthStore::new());
        let auth_service = AuthService::with_hashers(
            auth_store.clone(),
            &config,
            PasswordHasher::new(Argon2Params::test_default()),
            TokenHasher::test_default(),
        );
        let owner = auth_store
            .create_user("ada@example.com", "ada", "not-a-hash", Role::Member)
            .await
            .expect("owner user");
        let peer = auth_store
            .create_user("dan@example.com", "dan", "not-a-hash", Role::Member)
            .await
            .expect("peer user");
        let outsider = auth_store
            .create_user("bob@example.com", "bob", "not-a-hash", Role::Member)
            .await
            .expect("outsider user");
        let owner_session = auth_service
            .issue_session(&owner, AuthMethod::Password, Amr::PWD, false)
            .await
            .expect("owner session")
            .token;
        let peer_session = auth_service
            .issue_session(&peer, AuthMethod::Password, Amr::PWD, false)
            .await
            .expect("peer session")
            .token;
        let outsider_session = auth_service
            .issue_session(&outsider, AuthMethod::Password, Amr::PWD, false)
            .await
            .expect("outsider session")
            .token;

        let org_a = Uuid::now_v7();
        let org_b = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO organizations (id, name, display_name, is_default) \
             VALUES ($1, 'alpha', 'Alpha', TRUE), ($2, 'beta', 'Beta', FALSE)",
        )
        .bind(org_a)
        .bind(org_b)
        .execute(&pool)
        .await
        .expect("seed organizations");
        sqlx::query(
            "INSERT INTO users (id, username, email, status) VALUES \
             ($1, 'ada', 'ada@example.com', 'active'), \
             ($2, 'dan', 'dan@example.com', 'active'), \
             ($3, 'bob', 'bob@example.com', 'active')",
        )
        .bind(owner.id)
        .bind(peer.id)
        .bind(outsider.id)
        .execute(&pool)
        .await
        .expect("seed users");
        sqlx::query(
            "INSERT INTO organization_members (user_id, organization_id) VALUES \
             ($1, $2), ($3, $2), ($4, $5)",
        )
        .bind(owner.id)
        .bind(org_a)
        .bind(peer.id)
        .bind(outsider.id)
        .bind(org_b)
        .execute(&pool)
        .await
        .expect("seed memberships");

        // Template -> workspace -> build -> job -> resource chain; two agents
        // hang off the same resource.
        let template_id: Uuid = sqlx::query_scalar(
            "INSERT INTO templates (organization_id, name, display_name, description, icon, \
             provisioner, created_by) \
             VALUES ($1, 'docker', 'Docker', '', '', 'terraform'::provisioner_type, $2) \
             RETURNING id",
        )
        .bind(org_a)
        .bind(owner.id)
        .fetch_one(&pool)
        .await
        .expect("seed template");
        let version_job_id: Uuid = sqlx::query_scalar(
            "INSERT INTO provisioner_jobs (organization_id, initiator_id, job_type, provisioner, \
             input) VALUES ($1, $2, 'template_version_import', 'terraform'::provisioner_type, \
             '{}'::jsonb) RETURNING id",
        )
        .bind(org_a)
        .bind(owner.id)
        .fetch_one(&pool)
        .await
        .expect("seed version import job");
        let version_id: Uuid = sqlx::query_scalar(
            "INSERT INTO template_versions (template_id, organization_id, name, message, readme, \
             created_by, import_job_id) VALUES ($1, $2, 'v1', '', '', $3, $4) RETURNING id",
        )
        .bind(template_id)
        .bind(org_a)
        .bind(owner.id)
        .bind(version_job_id)
        .fetch_one(&pool)
        .await
        .expect("seed version");
        let workspace_id: Uuid = sqlx::query_scalar(
            "INSERT INTO workspaces (organization_id, owner_id, template_id, name) \
             VALUES ($1, $2, $3, 'dev') RETURNING id",
        )
        .bind(org_a)
        .bind(owner.id)
        .bind(template_id)
        .fetch_one(&pool)
        .await
        .expect("seed workspace");
        let job_id: Uuid = sqlx::query_scalar(
            "INSERT INTO provisioner_jobs (organization_id, initiator_id, job_type, provisioner, \
             input) VALUES ($1, $2, 'workspace_build', 'terraform'::provisioner_type, '{}'::jsonb) \
             RETURNING id",
        )
        .bind(org_a)
        .bind(owner.id)
        .fetch_one(&pool)
        .await
        .expect("seed job");
        sqlx::query(
            "INSERT INTO workspace_builds (workspace_id, template_version_id, build_number, \
             transition, initiator_id, job_id) \
             VALUES ($1, $2, 1, 'start', $3, $4)",
        )
        .bind(workspace_id)
        .bind(version_id)
        .bind(owner.id)
        .bind(job_id)
        .execute(&pool)
        .await
        .expect("seed build");
        let resource_id: Uuid = sqlx::query_scalar(
            "INSERT INTO workspace_resources (job_id, transition, type, name) \
             VALUES ($1, 'start', 'docker_container', 'dev') RETURNING id",
        )
        .bind(job_id)
        .fetch_one(&pool)
        .await
        .expect("seed resource");

        let keyring = Arc::new(EphemeralKeyRing::dev());
        let service = Arc::new(AgentService::new(keyring.clone()));
        let agent_token = AgentToken::generate().expect("mint agent token");
        let agent_b_token = AgentToken::generate().expect("mint agent-b token");
        let agent = Uuid::now_v7();
        let agent_b = Uuid::now_v7();
        for (id, name, token) in [
            (agent, "dev", &agent_token),
            (agent_b, "dev-2", &agent_b_token),
        ] {
            sqlx::query(
                "INSERT INTO workspace_agents (id, resource_id, name, auth_token_hash, \
                 architecture, operating_system, directory, version) \
                 VALUES ($1, $2, $3, $4, 'amd64', 'linux', '/home/coder', 'v1.0.0')",
            )
            .bind(id)
            .bind(resource_id)
            .bind(name)
            .bind(keyring.hash(token).expect("hash token"))
            .execute(&pool)
            .await
            .expect("seed agent");
        }

        // Owner holds the workspace-read grant the product's default member
        // role provides; the peer starts grant-less.
        let role_id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO roles (id, organization_id, name) VALUES ($1, $2, 'default-member')",
        )
        .bind(role_id)
        .bind(org_a)
        .execute(&pool)
        .await
        .expect("role");
        sqlx::query(
            "INSERT INTO role_grants (role_id, level, effect, resource_type, action) \
             VALUES ($1, 'org', 'allow', 'workspace', 'read')",
        )
        .bind(role_id)
        .execute(&pool)
        .await
        .expect("grant");
        sqlx::query(
            "INSERT INTO role_assignments (role_id, user_id, organization_id) VALUES ($1, $2, $3)",
        )
        .bind(role_id)
        .bind(owner.id)
        .bind(org_a)
        .execute(&pool)
        .await
        .expect("assignment");
        invalidate_role_cache();

        let mut state = AppState::new(config);
        state.db = Some(pool.clone());
        let app = Router::new()
            .nest("/api/v1", agents::agent_routes(service))
            .nest(
                "/api/v1",
                agent_detail_routes().layer(tower_http::add_extension::AddExtensionLayer::new(
                    auth_service,
                )),
            )
            .with_state(state);

        Some(Self {
            _pg: pg,
            fresh,
            pool,
            app,
            owner: owner_session,
            peer: peer_session,
            outsider: outsider_session,
            peer_id: peer.id,
            org_a,
            owner_id: owner.id,
            workspace: workspace_id,
            template: template_id,
            agent,
            agent_token: agent_token.as_str(),
            agent_b,
            agent_b_token: agent_b_token.as_str(),
        })
    }

    /// Attach an org-level workspace-read role for `user`.
    async fn grant_workspace_read(&self, user_id: Uuid) {
        let role_id = Uuid::now_v7();
        sqlx::query("INSERT INTO roles (id, organization_id, name) VALUES ($1, $2, $3)")
            .bind(role_id)
            .bind(self.org_a)
            .bind(format!("stats-{role_id}"))
            .execute(&self.pool)
            .await
            .expect("role");
        sqlx::query(
            "INSERT INTO role_grants (role_id, level, effect, resource_type, action) \
             VALUES ($1, 'org', 'allow', 'workspace', 'read')",
        )
        .bind(role_id)
        .execute(&self.pool)
        .await
        .expect("grant");
        sqlx::query(
            "INSERT INTO role_assignments (role_id, user_id, organization_id) VALUES ($1, $2, $3)",
        )
        .bind(role_id)
        .bind(user_id)
        .bind(self.org_a)
        .execute(&self.pool)
        .await
        .expect("assignment");
        invalidate_role_cache();
    }

    /// Open an epoch for one agent token and return its live epoch.
    async fn hello(&self, token: &str) -> u64 {
        let request = HelloRequest {
            agent_version: "1.0.0-dev".to_owned(),
            os: "linux".to_owned(),
            arch: "amd64".to_owned(),
            pid: 42,
            boot_id: "boot-1".to_owned(),
            hostname: "dev".to_owned(),
            capabilities: Vec::new(),
            resume: None,
        };
        let (status, body) = self.agent_post(token, "/hello", &request).await;
        assert_eq!(status, StatusCode::OK, "hello body: {body}");
        let response: HelloResponse = serde_json::from_value(body).expect("hello DTO");
        response.epoch
    }

    async fn post_stats(&self, token: &str, epoch: u64, cpu_percent: f64, memory_bytes: u64) {
        let request = StatsRequest {
            epoch,
            stats: StatsReport {
                cpu_percent,
                memory_bytes,
                ..StatsReport::default()
            },
            metrics: Vec::new(),
        };
        let (status, body) = self.agent_post(token, "/stats", &request).await;
        assert_eq!(status, StatusCode::OK, "stats body: {body}");
    }

    async fn report_metadata(
        &self,
        token: &str,
        key: &str,
        value: Option<&str>,
        error: Option<&str>,
    ) {
        let request = MetadataRequest {
            metadata: vec![MetadataReport {
                key: key.to_owned(),
                collected_at: Utc::now(),
                age_ms: 0,
                value: value.map(str::to_owned),
                error: error.map(str::to_owned),
            }],
        };
        let (status, body) = self.agent_post(token, "/metadata", &request).await;
        assert_eq!(status, StatusCode::OK, "metadata body: {body}");
    }

    async fn agent_post<T: serde::Serialize>(
        &self,
        token: &str,
        path: &str,
        payload: &T,
    ) -> (StatusCode, Value) {
        let response = self
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("http://localhost/api/v1/agent{path}"))
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::AUTHORIZATION, format!("Bearer {token}"))
                    .body(Body::from(
                        serde_json::to_vec(payload).expect("serialize payload"),
                    ))
                    .expect("request"),
            )
            .await
            .expect("response");
        decode(response).await
    }

    async fn get(&self, token: &str, path: &str) -> (StatusCode, Value) {
        let response = self
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri(path)
                    .header("authorization", format!("Bearer {token}"))
                    .body(Body::empty())
                    .expect("request"),
            )
            .await
            .expect("response");
        decode(response).await
    }

    /// One row of the samples table for one agent, newest first.
    async fn samples(&self, agent: Uuid) -> Vec<(f64, i64)> {
        sqlx::query_as::<_, (f64, i64)>(
            "SELECT cpu_percent, memory_bytes FROM agent_resource_samples \
             WHERE agent_id = $1 ORDER BY collected_at DESC",
        )
        .bind(agent)
        .fetch_all(&self.pool)
        .await
        .expect("samples")
    }

    async fn finish(self) {
        let Self {
            pool, fresh, ..
        } = self;
        pool.close().await;
        fresh.destroy().await.expect("drop test database");
    }
}

async fn decode(response: axum::response::Response) -> (StatusCode, Value) {
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 8 * 1024 * 1024)
        .await
        .expect("body");
    let value = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes)
            .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned()))
    };
    (status, value)
}

/// Ingest stamps the full tenant identity tuple from the token-scoped
/// agent context (never the report body) and the server clock.
#[tokio::test]
async fn stats_report_lands_a_tenant_scoped_sample() {
    let Some(f) = Fixture::start("stats_identity").await else {
        return;
    };
    let epoch = f.hello(&f.agent_token).await;
    f.post_stats(&f.agent_token, epoch, 25.5, 4_096).await;

    let row: (Uuid, Uuid, Uuid, Uuid, f64, i64, bool) = sqlx::query_as(
        "SELECT user_id, agent_id, workspace_id, template_id, cpu_percent, memory_bytes, \
                collected_at >= now() - interval '5 minutes' AS fresh \
           FROM agent_resource_samples WHERE agent_id = $1",
    )
    .bind(f.agent)
    .fetch_one(&f.pool)
    .await
    .expect("sample row");
    assert_eq!(row.0, f.owner_id, "owner stamp comes from the context");
    assert_eq!(row.1, f.agent);
    assert_eq!(row.2, f.workspace);
    assert_eq!(row.3, f.template);
    assert_eq!(row.4, 25.5);
    assert_eq!(row.5, 4_096);
    assert!(row.6, "collected_at is the server receive clock");
    f.finish().await;
}

/// A report for one agent must never be visible through another agent's
/// read, even for two agents sharing one workspace/build.
#[tokio::test]
async fn samples_are_isolated_between_agents() {
    let Some(f) = Fixture::start("stats_isolation").await else {
        return;
    };
    let epoch_a = f.hello(&f.agent_token).await;
    let epoch_b = f.hello(&f.agent_b_token).await;
    f.post_stats(&f.agent_token, epoch_a, 11.0, 1_111).await;
    f.post_stats(&f.agent_b_token, epoch_b, 22.0, 2_222).await;

    let (status, body) = f
        .get(&f.owner, &format!("/api/v1/agents/{}", f.agent))
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["resource_stats"]["current"]["cpu_percent"], 11.0);
    assert_eq!(body["resource_stats"]["recent"].as_array().expect("recent").len(), 1);

    let (status, body) = f
        .get(&f.owner, &format!("/api/v1/agents/{}", f.agent_b))
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["resource_stats"]["current"]["cpu_percent"], 22.0);
    let b_cpus: Vec<f64> = body["resource_stats"]["recent"]
        .as_array()
        .expect("recent")
        .iter()
        .map(|row| row["cpu_percent"].as_f64().expect("cpu"))
        .collect();
    let b_mem: Vec<i64> = body["resource_stats"]["recent"]
        .as_array()
        .expect("recent")
        .iter()
        .map(|row| row["memory_bytes"].as_i64().expect("mem"))
        .collect();
    assert_eq!(b_cpus, vec![22.0], "only agent B's own samples are visible");
    assert_eq!(b_mem, vec![2_222]);
    assert_eq!(f.samples(f.agent).await, vec![(11.0, 1_111)]);
    assert_eq!(f.samples(f.agent_b).await, vec![(22.0, 2_222)]);
    f.finish().await;
}

/// `current` is the newest stored sample; `recent` is newest-first and
/// bounded by the recency window (samples inside retention but outside the
/// window stay in `current`-only, never in `recent`).
#[tokio::test]
async fn detail_projects_current_and_bounded_recent_newest_first() {
    let Some(f) = Fixture::start("stats_reads").await else {
        return;
    };
    // An old-but-inside-retention sample (2 h: outside the 1 h recent
    // window, inside the 24 h horizon) recorded directly at the table.
    sqlx::query(
        "INSERT INTO agent_resource_samples \
                (user_id, agent_id, workspace_id, template_id, cpu_percent, memory_bytes, \
                 collected_at) \
         VALUES ($1, $2, $3, $4, 9.0, 999, now() - interval '2 hours')",
    )
    .bind(f.owner_id)
    .bind(f.agent)
    .bind(f.workspace)
    .bind(f.template)
    .execute(&f.pool)
    .await
    .expect("seed old sample");

    let epoch = f.hello(&f.agent_token).await;
    for cpu in [1.0, 2.0, 3.0] {
        f.post_stats(&f.agent_token, epoch, cpu, 1000).await;
    }

    let (status, body) = f
        .get(&f.owner, &format!("/api/v1/agents/{}", f.agent))
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let stats = &body["resource_stats"];
    assert_eq!(stats["current"]["cpu_percent"], 3.0, "newest sample wins");
    assert!(stats["current"]["age_seconds"].as_i64().is_some());
    assert_eq!(stats["retention_secs"], 86_400, "the declared horizon is projected");
    let recent: Vec<f64> = stats["recent"]
        .as_array()
        .expect("recent")
        .iter()
        .map(|row| row["cpu_percent"].as_f64().expect("cpu"))
        .collect();
    assert_eq!(recent, vec![3.0, 2.0, 1.0], "newest-first, window-bounded");
    assert!(
        !recent.contains(&9.0),
        "the 2 h sample must stay outside the 1 h recent window"
    );
    f.finish().await;
}

/// A never-reported agent reads as an honest no-data projection, never as
/// zeroed-out usage.
#[tokio::test]
async fn no_samples_reads_as_no_data_not_zero() {
    let Some(f) = Fixture::start("stats_no_data").await else {
        return;
    };
    let (status, body) = f
        .get(&f.owner, &format!("/api/v1/agents/{}", f.agent))
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let stats = &body["resource_stats"];
    assert!(!stats.is_null(), "current servers always project the field");
    assert!(stats["current"].is_null(), "no sample is null current, not 0");
    assert_eq!(stats["recent"].as_array().expect("recent").len(), 0);
    assert_eq!(stats["retention_secs"], 86_400);
    f.finish().await;
}

/// The ingest-path retention sweep prunes strictly-older rows and keeps
/// inside-horizon rows. The wall clock moves between the seeded boundary
/// row and the sweep, so the boundary is exercised at safe offsets on each
/// side of the 24 h horizon (a µs-exact edge is not observable against
/// `now()` without an injected clock).
#[tokio::test]
async fn retention_sweep_prunes_expired_and_keeps_inside_the_horizon() {
    let Some(f) = Fixture::start("stats_retention").await else {
        return;
    };
    // Expired: safely older than the 24 h horizon.
    sqlx::query(
        "INSERT INTO agent_resource_samples \
                (user_id, agent_id, workspace_id, template_id, cpu_percent, memory_bytes, \
                 collected_at) \
         VALUES ($1, $2, $3, $4, 8.0, 888, now() - interval '24 hours 5 minutes')",
    )
    .bind(f.owner_id)
    .bind(f.agent)
    .bind(f.workspace)
    .bind(f.template)
    .execute(&f.pool)
    .await
    .expect("seed expired sample");
    // Inside the horizon by a 5-minute safety margin.
    sqlx::query(
        "INSERT INTO agent_resource_samples \
                (user_id, agent_id, workspace_id, template_id, cpu_percent, memory_bytes, \
                 collected_at) \
         VALUES ($1, $2, $3, $4, 7.0, 777, now() - interval '23 hours 55 minutes')",
    )
    .bind(f.owner_id)
    .bind(f.agent)
    .bind(f.workspace)
    .bind(f.template)
    .execute(&f.pool)
    .await
    .expect("seed horizon sample");
    // An expired sample under the OTHER agent must survive this agent's
    // sweep only if it is not actually expired; make it expired and assert
    // it is ALSO pruned only by its own future sweep, i.e. untouched here.
    sqlx::query(
        "INSERT INTO agent_resource_samples \
                (user_id, agent_id, workspace_id, template_id, cpu_percent, memory_bytes, \
                 collected_at) \
         VALUES ($1, $2, $3, $4, 6.0, 666, now() - interval '24 hours 5 minutes')",
    )
    .bind(f.owner_id)
    .bind(f.agent_b)
    .bind(f.workspace)
    .bind(f.template)
    .execute(&f.pool)
    .await
    .expect("seed foreign expired sample");

    let epoch = f.hello(&f.agent_token).await;
    f.post_stats(&f.agent_token, epoch, 1.0, 111).await;

    assert_eq!(f.samples(f.agent).await, vec![(1.0, 111), (7.0, 777)]);
    assert_eq!(
        f.samples(f.agent_b).await,
        vec![(6.0, 666)],
        "agent A's sweep must not prune agent B's rows (sweeps are per agent)"
    );
    f.finish().await;
}

/// The projection rides the detail route's gate: unknown agents 404,
/// foreign-org and grant-less callers 403, and an org workspace-read grant
/// opens the usage view exactly like the rest of the detail payload.
#[tokio::test]
async fn resource_stats_read_requires_workspace_read() {
    let Some(f) = Fixture::start("stats_rbac").await else {
        return;
    };
    let epoch = f.hello(&f.agent_token).await;
    f.post_stats(&f.agent_token, epoch, 5.0, 555).await;

    let (status, _) = f
        .get(&f.owner, &format!("/api/v1/agents/{}", Uuid::now_v7()))
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "unknown agents hide");
    let (status, _) = f
        .get(&f.outsider, &format!("/api/v1/agents/{}", f.agent))
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "foreign org refuses");
    let (status, _) = f
        .get(&f.peer, &format!("/api/v1/agents/{}", f.agent))
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "grant-less member refuses");

    f.grant_workspace_read(f.peer_id).await;
    let (status, body) = f
        .get(&f.peer, &format!("/api/v1/agents/{}", f.agent))
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["resource_stats"]["current"]["cpu_percent"], 5.0);
    f.finish().await;
}

/// A collector failure lands as the agent's last good value plus a
/// sanitized single-line `last_error` (projected as the metadata entry's
/// `error`), and a later success clears the error — never the old empty
/// success-looking row.
#[tokio::test]
async fn metadata_failure_projects_error_then_success_clears_it() {
    let Some(f) = Fixture::start("metadata_error").await else {
        return;
    };
    // The agent forwards its last good value ("42%") alongside the failure.
    f.report_metadata(
        &f.agent_token,
        "disk",
        Some("42%"),
        Some("collector exited with ExitFailure\nstack:\n\tat df"),
    )
    .await;
    let (status, body) = f
        .get(&f.owner, &format!("/api/v1/agents/{}", f.agent))
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let entry = &body["metadata"].as_array().expect("metadata")[0];
    assert_eq!(entry["key"], "disk");
    assert_eq!(
        entry["value"], "42%",
        "the last good value must survive the failure"
    );
    let error = entry["error"].as_str().expect("error string");
    assert!(!error.is_empty(), "a failure must not project as success");
    assert!(
        !error.contains('\n') && error.contains("collector exited with ExitFailure"),
        "error must be sanitized to one line: {error:?}"
    );

    f.report_metadata(&f.agent_token, "disk", Some("55%"), None).await;
    let (status, body) = f
        .get(&f.owner, &format!("/api/v1/agents/{}", f.agent))
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let entry = &body["metadata"].as_array().expect("metadata")[0];
    assert_eq!(entry["value"], "55%");
    assert_eq!(entry["error"], "", "success clears the stored error");
    let stored_null: bool = sqlx::query_scalar(
        "SELECT last_error IS NULL FROM workspace_agent_metadata \
         WHERE agent_id = $1 AND key = 'disk'",
    )
    .bind(f.agent)
    .fetch_one(&f.pool)
    .await
    .expect("stored row");
    assert!(stored_null, "the success upsert must reset the error column");
    f.finish().await;
}
