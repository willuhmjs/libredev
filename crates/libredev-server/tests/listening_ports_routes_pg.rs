//! End-to-end shared-registry route coverage with real agent credentials.
//!
//! Two app states use independent pools over one database. This is the
//! multi-replica/failover shape: a report accepted by app A is read by app B,
//! and a newly assembled app C reads the same row after app A is gone.

use std::{collections::HashMap, sync::Arc};

use async_trait::async_trait;
use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Method, Request, StatusCode, header},
};
use chrono::Utc;
use libredev_agent_token::AgentToken;
use libredev_db::{FreshDb, MigrateDirection, TestPg, bundled_migrations, migrate};
use libredev_server::{
    ApiError, AppState, ServerOptions,
    agents::{AgentService, EphemeralKeyRing, KeyRing},
    authn::{
        AuthService,
        store::{Amr, AuthMethod, AuthStore, InMemoryAuthStore, Role, UserRecord},
    },
    listening_ports::LISTENING_PORTS_STALE_AFTER,
    router::api_router_with_auth,
    shutdown::NoopRegistry,
    terminal::{TerminalAuthorizer, TerminalGrant, TerminalService, UnavailablePtyDial},
};
use serde_json::{Value, json};
use sqlx::{PgPool, postgres::PgPoolOptions};
use tower::ServiceExt;
use uuid::Uuid;

struct Chain {
    organization: Uuid,
    workspace: Uuid,
    agent: Uuid,
    token: String,
}

struct Fixture {
    pg: TestPg,
    fresh: FreshDb,
    pool: PgPool,
    pool_a: PgPool,
    pool_b: PgPool,
    app_a: Router,
    app_b: Router,
    auth: AuthService,
    terminal: Arc<TerminalService>,
    agents: Arc<AgentService>,
    config: libredev_config::Deployment,
    owner_token: String,
    outsider_token: String,
    peer_token: String,
    a: Chain,
    b: Chain,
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
        let pool = fresh.pool().await.expect("pool");
        // Route behavior needs the baseline agent chain and registry table,
        // not unrelated concurrently developed HA schema objects.
        let migrations: Vec<_> = bundled_migrations()
            .expect("bundled migrations")
            .into_iter()
            .filter(|migration| {
                matches!(
                    migration.version.as_str(),
                    "0001_baseline_core"
                        | "0002_baseline_domains"
                        | "0003_provisionerd"
                        | "0040_agent_listening_ports"
                )
            })
            .collect();
        migrate(&pool, &migrations, MigrateDirection::Up)
            .await
            .expect("migrate");

        let config = libredev_config::Deployment::default();
        let auth_store = Arc::new(InMemoryAuthStore::new());
        let auth = AuthService::with_store(auth_store.clone(), &config);
        let owner_record = auth_store
            .create_user("ada@example.com", "ada", "hash", Role::Member)
            .await
            .expect("owner");
        let outsider_record = auth_store
            .create_user("bob@example.com", "bob", "hash", Role::Member)
            .await
            .expect("outsider");
        let peer_record = auth_store
            .create_user("dan@example.com", "dan", "hash", Role::Member)
            .await
            .expect("peer");
        let mut sessions = Vec::new();
        for user in [&owner_record, &outsider_record, &peer_record] {
            sessions.push(
                auth.issue_session(user, AuthMethod::Password, Amr::PWD, false)
                    .await
                    .expect("session")
                    .token,
            );
        }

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
             ($2, 'bob', 'bob@example.com', 'active'), \
             ($3, 'dan', 'dan@example.com', 'active')",
        )
        .bind(owner_record.id)
        .bind(outsider_record.id)
        .bind(peer_record.id)
        .execute(&pool)
        .await
        .expect("seed users");

        let keyring = Arc::new(EphemeralKeyRing::dev());
        let agents = Arc::new(AgentService::new(keyring.clone()));
        let a = seed_chain(&pool, org_a, owner_record.id, "a", &keyring).await;
        let b = seed_chain(&pool, org_b, outsider_record.id, "b", &keyring).await;
        let mut authorizer = FixtureAuthorizer::default();
        authorizer
            .grants
            .insert(a.agent, (a.workspace, vec![owner_record.id]));
        authorizer
            .grants
            .insert(b.agent, (b.workspace, vec![outsider_record.id]));
        let terminal = Arc::new(TerminalService::new(
            Arc::new(UnavailablePtyDial),
            Arc::new(authorizer),
        ));
        let pool_a = replica_pool(&fresh).await;
        let pool_b = replica_pool(&fresh).await;
        let app_a = make_app(&config, &auth, &terminal, &agents, pool_a.clone());
        let app_b = make_app(&config, &auth, &terminal, &agents, pool_b.clone());
        Some(Self {
            pg,
            fresh,
            pool,
            pool_a,
            pool_b,
            app_a,
            app_b,
            auth,
            terminal,
            agents,
            config,
            owner_token: sessions[0].clone(),
            outsider_token: sessions[1].clone(),
            peer_token: sessions[2].clone(),
            a,
            b,
        })
    }

    fn app(&self, pool: PgPool) -> Router {
        make_app(&self.config, &self.auth, &self.terminal, &self.agents, pool)
    }

    async fn finish(self) {
        let Self {
            pg,
            fresh,
            pool,
            pool_a,
            pool_b,
            app_a,
            app_b,
            ..
        } = self;
        drop(app_a);
        drop(app_b);
        pool.close().await;
        pool_a.close().await;
        pool_b.close().await;
        fresh.destroy().await.expect("drop test database");
        drop(pg);
    }
}

#[derive(Default)]
struct FixtureAuthorizer {
    /// agent -> (workspace, users allowed to connect)
    grants: HashMap<Uuid, (Uuid, Vec<Uuid>)>,
}

#[async_trait]
impl TerminalAuthorizer for FixtureAuthorizer {
    async fn authorize_connect(
        &self,
        user: &UserRecord,
        _token_scope: Option<libredev_server::authorization::model::Scope>,
        agent_id: Uuid,
    ) -> Result<TerminalGrant, ApiError> {
        let Some((workspace, allowed)) = self.grants.get(&agent_id) else {
            return Err(ApiError::from(libredev_common::Error::not_found()));
        };
        if !allowed.contains(&user.id) {
            return Err(ApiError::from(libredev_common::Error::forbidden(
                "Workspace connect permission is required.",
            )));
        }
        Ok(TerminalGrant {
            workspace_id: *workspace,
        })
    }
}

fn make_app(
    config: &libredev_config::Deployment,
    auth: &AuthService,
    terminal: &Arc<TerminalService>,
    agents: &Arc<AgentService>,
    pool: PgPool,
) -> Router {
    let mut state = AppState::with_options(
        config.clone(),
        ServerOptions::default(),
        Some(pool),
        Arc::new(NoopRegistry),
    )
    .with_auth(auth.clone())
    .with_terminal(terminal.clone());
    state.agents = agents.clone();
    Router::new()
        .nest("/api/v1", api_router_with_auth(&state, auth.clone()))
        .with_state(state)
}

async fn replica_pool(fresh: &FreshDb) -> PgPool {
    PgPoolOptions::new()
        .max_connections(4)
        .connect(&fresh.url)
        .await
        .expect("replica pool")
}

async fn seed_chain(
    pool: &PgPool,
    organization: Uuid,
    owner: Uuid,
    name: &str,
    keyring: &Arc<EphemeralKeyRing>,
) -> Chain {
    let template: Uuid = sqlx::query_scalar(
        "INSERT INTO templates (organization_id, name, display_name, description, icon, \
         provisioner, created_by) VALUES ($1, $2, $2, '', '', 'terraform'::provisioner_type, $3) \
         RETURNING id",
    )
    .bind(organization)
    .bind(format!("tpl-{name}"))
    .bind(owner)
    .fetch_one(pool)
    .await
    .expect("seed template");
    let import_job: Uuid = sqlx::query_scalar(
        "INSERT INTO provisioner_jobs (organization_id, initiator_id, job_type, provisioner, input) \
         VALUES ($1, $2, 'template_version_import', 'terraform'::provisioner_type, '{}'::jsonb) \
         RETURNING id",
    )
    .bind(organization)
    .bind(owner)
    .fetch_one(pool)
    .await
    .expect("seed import job");
    let version: Uuid = sqlx::query_scalar(
        "INSERT INTO template_versions (template_id, organization_id, name, message, readme, \
         created_by, import_job_id) VALUES ($1, $2, 'v1', '', '', $3, $4) RETURNING id",
    )
    .bind(template)
    .bind(organization)
    .bind(owner)
    .bind(import_job)
    .fetch_one(pool)
    .await
    .expect("seed version");
    let workspace: Uuid = sqlx::query_scalar(
        "INSERT INTO workspaces (organization_id, owner_id, template_id, name) \
         VALUES ($1, $2, $3, $4) RETURNING id",
    )
    .bind(organization)
    .bind(owner)
    .bind(template)
    .bind(format!("ws-{name}"))
    .fetch_one(pool)
    .await
    .expect("seed workspace");
    let build_job: Uuid = sqlx::query_scalar(
        "INSERT INTO provisioner_jobs (organization_id, initiator_id, job_type, provisioner, input) \
         VALUES ($1, $2, 'workspace_build', 'terraform'::provisioner_type, '{}'::jsonb) \
         RETURNING id",
    )
    .bind(organization)
    .bind(owner)
    .fetch_one(pool)
    .await
    .expect("seed build job");
    sqlx::query(
        "INSERT INTO workspace_builds (workspace_id, template_version_id, build_number, transition, \
         initiator_id, job_id) VALUES ($1, $2, 1, 'start', $3, $4)",
    )
    .bind(workspace)
    .bind(version)
    .bind(owner)
    .bind(build_job)
    .execute(pool)
    .await
    .expect("seed build");
    let resource: Uuid = sqlx::query_scalar(
        "INSERT INTO workspace_resources (job_id, transition, type, name) \
         VALUES ($1, 'start', 'docker_container', $2) RETURNING id",
    )
    .bind(build_job)
    .bind(format!("resource-{name}"))
    .fetch_one(pool)
    .await
    .expect("seed resource");
    let token = AgentToken::generate().expect("mint agent token");
    let agent: Uuid = sqlx::query_scalar(
        "INSERT INTO workspace_agents (resource_id, name, auth_token_hash, architecture, operating_system) \
         VALUES ($1, $2, $3, 'amd64', 'linux') RETURNING id",
    )
    .bind(resource)
    .bind(format!("agent-{name}"))
    .bind(keyring.hash(&token).expect("hash agent token"))
    .fetch_one(pool)
    .await
    .expect("seed agent");
    Chain {
        organization,
        workspace,
        agent,
        token: token.as_str(),
    }
}

async fn send(
    app: &Router,
    method: Method,
    uri: String,
    token: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut builder = Request::builder().method(method).uri(uri);
    if !token.is_empty() {
        builder = builder.header(header::AUTHORIZATION, format!("Bearer {token}"));
    }
    let body = if let Some(body) = body {
        builder = builder.header(header::CONTENT_TYPE, "application/json");
        Body::from(serde_json::to_vec(&body).expect("json body"))
    } else {
        Body::empty()
    };
    let response = app
        .clone()
        .oneshot(builder.body(body).expect("request"))
        .await
        .expect("route response");
    let status = response.status();
    let bytes = to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("response bytes");
    let value = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap_or_else(|error| {
            panic!(
                "invalid JSON response {error}: {}",
                String::from_utf8_lossy(&bytes)
            )
        })
    };
    (status, value)
}

#[tokio::test]
async fn reports_reads_replay_and_failover_use_shared_state() {
    let Some(mut fixture) = Fixture::start("listening_ports_routes").await else {
        return;
    };
    let report_uri = "/api/v1/agent/listening-ports".to_owned();
    let (status, body) = send(
        &fixture.app_a,
        Method::POST,
        report_uri.clone(),
        &fixture.a.token,
        Some(json!({"ports": [9000, 8080, 9000]})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let read_a = format!("/api/v1/agents/{}/listening-ports", fixture.a.agent);
    let (status, body) = send(
        &fixture.app_b,
        Method::GET,
        read_a.clone(),
        &fixture.owner_token,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["ports"], json!([8080, 9000]));
    assert_eq!(body["stale"], json!(false));
    assert_eq!(body["protocol"], "tcp");

    // A retry is still one latest-state row, with canonical sorted ports.
    let (status, body) = send(
        &fixture.app_a,
        Method::POST,
        report_uri.clone(),
        &fixture.a.token,
        Some(json!({"ports": [9000, 8080, 9000]})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let rows: i64 =
        sqlx::query_scalar("SELECT count(*) FROM agent_listening_ports WHERE agent_id = $1")
            .bind(fixture.a.agent)
            .fetch_one(&fixture.pool)
            .await
            .expect("row count");
    assert_eq!(rows, 1);

    // The second agent belongs to another organization. Its report cannot
    // alter A, and the owner's lack of connect on B stays a 403.
    let (status, body) = send(
        &fixture.app_a,
        Method::POST,
        report_uri,
        &fixture.b.token,
        Some(json!({"ports": [9999]})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let read_b = format!("/api/v1/agents/{}/listening-ports", fixture.b.agent);
    let (status, body) = send(
        &fixture.app_b,
        Method::GET,
        read_b.clone(),
        &fixture.outsider_token,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["ports"], json!([9999]));
    let (status, _) = send(
        &fixture.app_b,
        Method::GET,
        read_b,
        &fixture.owner_token,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = send(
        &fixture.app_b,
        Method::GET,
        read_a.clone(),
        &fixture.peer_token,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, body) = send(
        &fixture.app_b,
        Method::GET,
        read_a.clone(),
        &fixture.owner_token,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body["ports"],
        json!([8080, 9000]),
        "the foreign organization's report must not alter agent A"
    );

    // An old row is returned as stale, not as a current empty listener set.
    let old = Utc::now() - LISTENING_PORTS_STALE_AFTER - chrono::Duration::seconds(1);
    sqlx::query(
        "UPDATE agent_listening_ports SET collected_at = $2, received_at = $2, \
         ports = ARRAY[8080]::integer[] WHERE agent_id = $1",
    )
    .bind(fixture.a.agent)
    .bind(old)
    .execute(&fixture.pool)
    .await
    .expect("age stored report");
    let (status, body) = send(
        &fixture.app_b,
        Method::GET,
        read_a.clone(),
        &fixture.owner_token,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["stale"], json!(true));
    assert_eq!(body["ports"], json!([8080]));

    // Restore a fresh report, then remove app A and its pool. App B and a
    // newly assembled app C both read the durable row.
    let (status, body) = send(
        &fixture.app_a,
        Method::POST,
        "/api/v1/agent/listening-ports".to_owned(),
        &fixture.a.token,
        Some(json!({"ports": [8080, 9000]})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    fixture.app_a = Router::new();
    fixture.pool_a.close().await;
    let (status, body) = send(
        &fixture.app_b,
        Method::GET,
        read_a.clone(),
        &fixture.owner_token,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["ports"], json!([8080, 9000]));

    let pool_c = replica_pool(&fixture.fresh).await;
    let app_c = fixture.app(pool_c.clone());
    let (status, body) = send(&app_c, Method::GET, read_a, &fixture.owner_token, None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["ports"], json!([8080, 9000]));
    drop(app_c);
    pool_c.close().await;

    assert_ne!(fixture.a.organization, fixture.b.organization);
    fixture.finish().await;
}
