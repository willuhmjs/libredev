//! Focused route/stream coverage for `GET /api/v1/agent/reinit`.
//!
//! Written for gate 172 (P0-3), **not run** under the gate's no-build/no-test
//! restriction. The harness is hermetic when invoked by its owner: fresh
//! PostgreSQL, loopback-only axum servers, real agent credentials, local wakes,
//! a second PG-LISTEN replica, and a raw listener outside the local hub
//! registry. No live deployment or external system is used.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::http::{HeaderValue, StatusCode};
use libredev_agent_token::AgentToken;
use libredev_db::{FreshDb, MigrateDirection, TestPg, bundled_migrations, migrate};
use libredev_server::agents::{AgentService, EphemeralKeyRing, KeyRing, agent_routes};
use libredev_server::authn::store::{Amr, AuthMethod, AuthStore, Role};
use libredev_server::authn::{AuthService, InMemoryAuthStore};
use libredev_server::realtime::pubsub::Publisher as _;
use libredev_server::realtime::{RealtimeHub, RealtimeOptions, Topic, wake};
use libredev_server::{AppState, realtime};
use sqlx::postgres::{PgListener, PgPoolOptions};
use sqlx::{PgPool, Postgres, Transaction};
use tower_http::add_extension::AddExtensionLayer;
use uuid::Uuid;

const SHORT: Duration = Duration::from_millis(200);
const STREAM_TIMEOUT: Duration = Duration::from_secs(5);

struct OrgFixture {
    id: Uuid,
    owner_id: Uuid,
    member_id: Uuid,
    template_id: Uuid,
    version_id: Uuid,
}

#[derive(Debug, Clone)]
struct AgentFixture {
    workspace_id: Uuid,
    build_id: Uuid,
    agent_id: Uuid,
    token: String,
}

#[derive(Debug, Clone)]
struct ClaimFixture {
    workspace_id: Uuid,
    build_id: Uuid,
    job_id: Uuid,
    owner_id: Uuid,
}

struct Replica {
    addr: SocketAddr,
    server: tokio::task::JoinHandle<()>,
    hub: RealtimeHub,
    state: AppState,
}

struct Fixture {
    pg: TestPg,
    fresh: FreshDb,
    pool: PgPool,
    config: libredev_config::Deployment,
    service: Arc<AgentService>,
    keyring: Arc<EphemeralKeyRing>,
    auth: AuthService,
    org: OrgFixture,
    member_token: String,
    member_id: Uuid,
    replicas: Vec<Replica>,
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
            .max_connections(20)
            .connect(&fresh.url)
            .await
            .expect("connect pool");
        let migrations = bundled_migrations().expect("load migrations");
        migrate(&pool, &migrations, MigrateDirection::Up)
            .await
            .expect("migrate");

        let config = libredev_config::Deployment::default();
        let auth_store = Arc::new(InMemoryAuthStore::new());
        let auth = AuthService::with_store(auth_store.clone(), &config);
        let owner = auth_store
            .create_user(
                &format!("owner-{tag}@example.com"),
                &format!("owner-{tag}"),
                "not-a-password-hash",
                Role::Member,
            )
            .await
            .expect("owner auth user");
        let member = auth_store
            .create_user(
                &format!("member-{tag}@example.com"),
                &format!("member-{tag}"),
                "not-a-password-hash",
                Role::Member,
            )
            .await
            .expect("member auth user");
        let member_token = auth
            .issue_session(&member, AuthMethod::Password, Amr::PWD, false)
            .await
            .expect("member session")
            .token;
        let org = seed_org(&pool, tag, owner.id, member.id).await;
        let keyring = Arc::new(EphemeralKeyRing::dev());
        let service = Arc::new(AgentService::new(keyring.clone()));
        let options = RealtimeOptions {
            sse_max_streams_per_user: 1,
            sse_writer_capacity: 4,
            wake_relay_capacity: 2,
            heartbeat_interval: Duration::from_secs(60),
            backup_poll_interval: Duration::from_millis(50),
            ..RealtimeOptions::default()
        };
        let hub = RealtimeHub::in_memory(options);
        let mut fixture = Self {
            pg,
            fresh,
            pool,
            config,
            service,
            keyring,
            auth,
            org,
            member_token,
            member_id: member.id,
            replicas: Vec::new(),
        };
        fixture.push_replica(hub).await;
        Some(fixture)
    }

    async fn push_replica(&mut self, hub: RealtimeHub) -> usize {
        let mut state = AppState::new(self.config.clone())
            .with_realtime(hub.clone())
            .with_auth(self.auth.clone());
        state.db = Some(self.pool.clone());
        let app = Router::new()
            .nest(
                "/api/v1",
                agent_routes(self.service.clone())
                    .merge(realtime::routes())
                    .layer(AddExtensionLayer::new(self.auth.clone())),
            )
            .with_state(state.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback test listener");
        let addr = listener.local_addr().expect("listener address");
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        self.replicas.push(Replica {
            addr,
            server,
            hub,
            state,
        });
        self.replicas.len() - 1
    }

    async fn start_pg_replica(&mut self) -> usize {
        let hub = RealtimeHub::connect_pg(
            self.pool.clone(),
            RealtimeOptions {
                sse_max_streams_per_user: 1,
                sse_writer_capacity: 4,
                wake_relay_capacity: 2,
                heartbeat_interval: Duration::from_secs(60),
                // Keep the HA assertion independent of backup-poll delivery:
                // only the raw transactional NOTIFY can wake this replica.
                backup_poll_interval: Duration::from_secs(30),
                ..RealtimeOptions::default()
            },
        )
        .await
        .expect("connect second PG-LISTEN replica");
        self.push_replica(hub).await
    }

    fn url(&self, replica: usize, path: &str) -> String {
        format!("http://{}{path}", self.replicas[replica].addr)
    }

    async fn wait_idle(&self, replica: usize) {
        tokio::time::timeout(
            STREAM_TIMEOUT,
            self.replicas[replica].hub.registry().wait_idle(),
        )
        .await
        .expect("stream permit released");
    }

    fn reinit_request(
        &self,
        replica: usize,
        token: Option<&str>,
        query: &str,
    ) -> reqwest::RequestBuilder {
        let mut request = reqwest::Client::new()
            .get(self.url(replica, &format!("/api/v1/agent/reinit?{query}")))
            .header("accept", "text/event-stream");
        if let Some(token) = token {
            request = request.bearer_auth(token);
        }
        request
    }

    async fn open_reinit(
        &self,
        replica: usize,
        token: &str,
        query: &str,
        cursor: Option<Uuid>,
    ) -> reqwest::Response {
        let mut request = self.reinit_request(replica, Some(token), query);
        if let Some(cursor) = cursor {
            request = request.header("Last-Event-ID", cursor.to_string());
        }
        let response = request.send().await.expect("open reinit stream");
        let status = response.status();
        if status != StatusCode::OK {
            let body = response.text().await.expect("error body");
            panic!("reinit open returned {status}: {body}");
        }
        response
    }

    async fn status(response: reqwest::Response) -> (StatusCode, String) {
        let status = response.status();
        let body = response.text().await.expect("response body");
        (status, body)
    }

    async fn seed_agent(&self, name: &str, is_prebuild: bool, is_claim: bool) -> AgentFixture {
        self.seed_agent_in_org(&self.org, name, is_prebuild, is_claim)
            .await
    }

    async fn seed_agent_in_org(
        &self,
        org: &OrgFixture,
        name: &str,
        is_prebuild: bool,
        is_claim: bool,
    ) -> AgentFixture {
        let workspace_id = Uuid::now_v7();
        let build_id = Uuid::now_v7();
        let job_id = Uuid::now_v7();
        let resource_id = Uuid::now_v7();
        let agent_id = Uuid::now_v7();
        let token = AgentToken::generate().expect("mint agent token");
        let hash = self.keyring.hash(&token).expect("hash agent token");
        sqlx::query(
            "INSERT INTO workspaces
                 (id, organization_id, owner_id, template_id, name, is_prebuild, is_prebuild_claim)
             VALUES ($1, $2, $3, $4, $5, $6, $7)",
        )
        .bind(workspace_id)
        .bind(org.id)
        .bind(org.owner_id)
        .bind(org.template_id)
        .bind(name)
        .bind(is_prebuild)
        .bind(is_claim)
        .execute(&self.pool)
        .await
        .expect("seed workspace");
        sqlx::query(
            "INSERT INTO provisioner_jobs
                 (id, organization_id, initiator_id, job_type, provisioner, input)
             VALUES ($1, $2, $3, 'workspace_build', 'terraform', '{}'::jsonb)",
        )
        .bind(job_id)
        .bind(org.id)
        .bind(org.owner_id)
        .execute(&self.pool)
        .await
        .expect("seed build job");
        sqlx::query(
            "INSERT INTO workspace_builds
                 (id, workspace_id, template_version_id, build_number, transition, initiator_id, job_id)
             VALUES ($1, $2, $3, 1, 'start', $4, $5)",
        )
        .bind(build_id)
        .bind(workspace_id)
        .bind(org.version_id)
        .bind(org.owner_id)
        .bind(job_id)
        .execute(&self.pool)
        .await
        .expect("seed build");
        sqlx::query(
            "INSERT INTO workspace_resources (id, job_id, transition, type, name)
             VALUES ($1, $2, 'start', 'docker_container', 'dev')",
        )
        .bind(resource_id)
        .bind(job_id)
        .execute(&self.pool)
        .await
        .expect("seed resource");
        sqlx::query(
            "INSERT INTO workspace_agents
                 (id, resource_id, name, auth_token_hash, architecture, operating_system)
             VALUES ($1, $2, $3, $4, 'unknown', 'linux')",
        )
        .bind(agent_id)
        .bind(resource_id)
        .bind(format!("{name}-agent"))
        .bind(hash)
        .execute(&self.pool)
        .await
        .expect("seed agent");
        AgentFixture {
            workspace_id,
            build_id,
            agent_id,
            token: token.as_str().to_owned(),
        }
    }

    /// Add the claim build and durable intent while leaving the authenticated
    /// agent on build #1. This is the intended immediate-predecessor window.
    async fn seed_claim(&self, agent: &AgentFixture) -> ClaimFixture {
        self.seed_claim_in_org(agent, &self.org).await
    }

    async fn seed_claim_in_org(
        &self,
        agent: &AgentFixture,
        org: &OrgFixture,
    ) -> ClaimFixture {
        let build_id = Uuid::now_v7();
        let job_id = Uuid::now_v7();
        let owner_id = org.member_id;
        sqlx::query(
            "INSERT INTO provisioner_jobs
                 (id, organization_id, initiator_id, job_type, provisioner, input)
             VALUES ($1, $2, $3, 'workspace_build', 'terraform', '{}'::jsonb)",
        )
        .bind(job_id)
        .bind(org.id)
        .bind(owner_id)
        .execute(&self.pool)
        .await
        .expect("seed claim job");
        sqlx::query(
            "INSERT INTO workspace_builds
                 (id, workspace_id, template_version_id, build_number, transition, initiator_id, job_id)
             VALUES ($1, $2, $3, 2, 'start', $4, $5)",
        )
        .bind(build_id)
        .bind(agent.workspace_id)
        .bind(org.version_id)
        .bind(owner_id)
        .bind(job_id)
        .execute(&self.pool)
        .await
        .expect("seed claim build");
        sqlx::query(
            "INSERT INTO prebuild_claim_reinits
                 (workspace_id, build_id, build_number, owner_id)
             VALUES ($1, $2, 2, $3)",
        )
        .bind(agent.workspace_id)
        .bind(build_id)
        .bind(owner_id)
        .execute(&self.pool)
        .await
        .expect("seed reinit intent");
        sqlx::query(
            "UPDATE workspaces
                SET owner_id = $2, is_prebuild = FALSE, is_prebuild_claim = TRUE
              WHERE id = $1",
        )
        .bind(agent.workspace_id)
        .bind(owner_id)
        .execute(&self.pool)
        .await
        .expect("claim workspace ownership");
        ClaimFixture {
            workspace_id: agent.workspace_id,
            build_id,
            job_id,
            owner_id,
        }
    }

    async fn seed_later_build(&self, agent: &AgentFixture, build_number: i32) -> Uuid {
        let build_id = Uuid::now_v7();
        let job_id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO provisioner_jobs
                 (id, organization_id, initiator_id, job_type, provisioner, input)
             VALUES ($1, $2, $3, 'workspace_build', 'terraform', '{}'::jsonb)",
        )
        .bind(job_id)
        .bind(self.org.id)
        .bind(self.org.owner_id)
        .execute(&self.pool)
        .await
        .expect("seed later job");
        sqlx::query(
            "INSERT INTO workspace_builds
                 (id, workspace_id, template_version_id, build_number, transition, initiator_id, job_id)
             VALUES ($1, $2, $3, $4, 'start', $5, $6)",
        )
        .bind(build_id)
        .bind(agent.workspace_id)
        .bind(self.org.version_id)
        .bind(build_number)
        .bind(self.org.owner_id)
        .bind(job_id)
        .execute(&self.pool)
        .await
        .expect("seed later build");
        build_id
    }

    async fn mark_emitted_tx(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        claim: &ClaimFixture,
    ) -> bool {
        let transitioned = sqlx::query(
            "UPDATE prebuild_claim_reinits
                SET emitted_at = now()
              WHERE workspace_id = $1 AND build_id = $2
                AND emitted_at IS NULL AND terminal_status IS NULL",
        )
        .bind(claim.workspace_id)
        .bind(claim.build_id)
        .execute(&mut **tx)
        .await
        .expect("mark reinit emitted")
        .rows_affected()
            == 1;
        if transitioned {
            sqlx::query(
                "UPDATE provisioner_jobs
                    SET completed_at = now(), canceled_at = NULL, error = ''
                  WHERE id = $1",
            )
            .bind(claim.job_id)
            .execute(&mut **tx)
            .await
            .expect("mark claim job succeeded");
        }
        transitioned
    }

    async fn mark_emitted(&self, claim: &ClaimFixture) {
        let mut tx = self.pool.begin().await.expect("begin emission");
        assert!(self.mark_emitted_tx(&mut tx, claim).await);
        tx.commit().await.expect("commit emission");
    }

    async fn emit_local(&self, claim: &ClaimFixture) {
        self.mark_emitted(claim).await;
        wake::publish_local(
            &Topic::prebuild_reinit(claim.workspace_id),
            &wake::prebuild_reinit(claim.workspace_id, claim.build_id),
        )
        .await;
    }

    /// Use the real dual-transport wake helper. The in-transaction local hint
    /// can fire before commit; only the explicit post-commit local re-wake and
    /// transactional NOTIFY are authoritative.
    async fn emit_transactional(&self, claim: &ClaimFixture, commit: bool) {
        let mut tx = self.pool.begin().await.expect("begin transactional emission");
        assert!(self.mark_emitted_tx(&mut tx, claim).await);
        wake::publish_in_tx(
            &mut tx,
            &Topic::prebuild_reinit(claim.workspace_id),
            &wake::prebuild_reinit(claim.workspace_id, claim.build_id),
        )
        .await
        .expect("transactional identity wake");
        if commit {
            tx.commit().await.expect("commit emission");
            wake::publish_local(
                &Topic::prebuild_reinit(claim.workspace_id),
                &wake::prebuild_reinit(claim.workspace_id, claim.build_id),
            )
            .await;
        } else {
            tx.rollback().await.expect("roll back emission");
        }
    }

    /// Deliberately avoid every process-local helper: only SQL UPDATE +
    /// `pg_notify` in one transaction can wake the second PG replica.
    async fn emit_raw(&self, claim: &ClaimFixture) {
        let mut tx = self.pool.begin().await.expect("begin raw emission");
        assert!(self.mark_emitted_tx(&mut tx, claim).await);
        let topic = Topic::prebuild_reinit(claim.workspace_id);
        let payload = String::from_utf8(wake::prebuild_reinit(
            claim.workspace_id,
            claim.build_id,
        ))
        .expect("UTF-8 identity wake");
        sqlx::query("SELECT pg_notify($1, $2)")
            .bind(topic.as_str())
            .bind(payload)
            .execute(&mut *tx)
            .await
            .expect("raw transactional NOTIFY");
        tx.commit().await.expect("commit raw emission");
    }

    async fn fail_local(&self, claim: &ClaimFixture) {
        let mut tx = self.pool.begin().await.expect("begin failure");
        sqlx::query(
            "UPDATE prebuild_claim_reinits
                SET terminal_status = 'failed'
              WHERE workspace_id = $1 AND build_id = $2
                AND emitted_at IS NULL AND terminal_status IS NULL",
        )
        .bind(claim.workspace_id)
        .bind(claim.build_id)
        .execute(&mut *tx)
        .await
        .expect("mark reinit failed");
        sqlx::query(
            "UPDATE provisioner_jobs
                SET completed_at = now(), canceled_at = NULL, error = 'apply failed'
              WHERE id = $1",
        )
        .bind(claim.job_id)
        .execute(&mut *tx)
        .await
        .expect("fail claim job");
        tx.commit().await.expect("commit failure");
        wake::publish_local(
            &Topic::prebuild_reinit(claim.workspace_id),
            &wake::prebuild_reinit(claim.workspace_id, claim.build_id),
        )
        .await;
    }

    async fn listen(&self, claim: &ClaimFixture) -> PgListener {
        let mut listener = PgListener::connect_with(&self.pool)
            .await
            .expect("connect raw listener");
        listener
            .listen(Topic::prebuild_reinit(claim.workspace_id).as_str())
            .await
            .expect("LISTEN reinit topic");
        listener
    }

    async fn finish(mut self) {
        for replica in self.replicas.drain(..) {
            replica.server.abort();
        }
        self.pool.close().await;
        self.fresh.destroy().await.expect("drop test database");
        drop(self.pg);
    }
}

async fn seed_org(pool: &PgPool, tag: &str, owner_id: Uuid, member_id: Uuid) -> OrgFixture {
    let id = Uuid::now_v7();
    let template_id = Uuid::now_v7();
    let version_id = Uuid::now_v7();
    let import_job_id = Uuid::now_v7();
    sqlx::query("INSERT INTO organizations (id, name) VALUES ($1, $2)")
        .bind(id)
        .bind(format!("reinit-{tag}"))
        .execute(pool)
        .await
        .expect("seed organization");
    sqlx::query(
        "INSERT INTO users (id, username, email, status) VALUES
             ($1, $2, $3, 'active'), ($4, $5, $6, 'active')",
    )
    .bind(owner_id)
    .bind(format!("owner-{tag}"))
    .bind(format!("owner-{tag}@example.com"))
    .bind(member_id)
    .bind(format!("member-{tag}"))
    .bind(format!("member-{tag}@example.com"))
    .execute(pool)
    .await
    .expect("seed users");
    sqlx::query(
        "INSERT INTO organization_members (user_id, organization_id) VALUES ($1, $3), ($2, $3)",
    )
    .bind(owner_id)
    .bind(member_id)
    .bind(id)
    .execute(pool)
    .await
    .expect("seed memberships");
    sqlx::query(
        "INSERT INTO templates (id, organization_id, name, provisioner, created_by)
         VALUES ($1, $2, $3, 'terraform', $4)",
    )
    .bind(template_id)
    .bind(id)
    .bind(format!("template-{tag}"))
    .bind(owner_id)
    .execute(pool)
    .await
    .expect("seed template");
    sqlx::query(
        "INSERT INTO provisioner_jobs
             (id, organization_id, initiator_id, job_type, provisioner, input)
         VALUES ($1, $2, $3, 'template_version_import', 'terraform', '{}'::jsonb)",
    )
    .bind(import_job_id)
    .bind(id)
    .bind(owner_id)
    .execute(pool)
    .await
    .expect("seed import job");
    sqlx::query(
        "INSERT INTO template_versions
             (id, template_id, organization_id, name, created_by, import_job_id)
         VALUES ($1, $2, $3, 'v1', $4, $5)",
    )
    .bind(version_id)
    .bind(template_id)
    .bind(id)
    .bind(owner_id)
    .bind(import_job_id)
    .execute(pool)
    .await
    .expect("seed template version");
    OrgFixture {
        id,
        owner_id,
        member_id,
        template_id,
        version_id,
    }
}

async fn next_payload(listener: &mut PgListener, claim: &ClaimFixture) -> serde_json::Value {
    let notification = tokio::time::timeout(STREAM_TIMEOUT, listener.recv())
        .await
        .expect("raw NOTIFY arrives")
        .expect("read raw NOTIFY");
    assert_eq!(
        notification.channel(),
        Topic::prebuild_reinit(claim.workspace_id).as_str()
    );
    serde_json::from_str(notification.payload()).expect("identity wake JSON")
}

async fn assert_no_payload(listener: &mut PgListener) {
    assert!(
        tokio::time::timeout(SHORT, listener.recv()).await.is_err(),
        "unexpected pre-commit, duplicate, or rolled-back NOTIFY"
    );
}

fn assert_identity_wake(payload: &serde_json::Value, claim: &ClaimFixture) {
    let object = payload.as_object().expect("wake object");
    assert_eq!(object.len(), 3);
    assert_eq!(payload["workspace_id"], claim.workspace_id.to_string());
    assert_eq!(payload["build_id"], claim.build_id.to_string());
    assert_eq!(payload["change"], "prebuild-reinit");
    for forbidden in [
        "owner_id",
        "reason",
        "seq",
        "status",
        "error",
        "token",
        "plaintext",
        "ciphertext",
        "secret",
    ] {
        assert!(payload.get(forbidden).is_none(), "leaked {forbidden}");
    }
}

fn assert_event(event: &serde_json::Value, agent: &AgentFixture, claim: &ClaimFixture) {
    let object = event.as_object().expect("event object");
    assert_eq!(object.len(), 3, "exact authorized row projection");
    assert_eq!(event["workspace_id"], agent.workspace_id.to_string());
    assert_eq!(event["owner_id"], claim.owner_id.to_string());
    assert_eq!(event["reason"], "prebuild_claimed");
    for forbidden in [
        "build_id",
        "seq",
        "status",
        "error",
        "token",
        "plaintext",
        "ciphertext",
        "secret",
    ] {
        assert!(event.get(forbidden).is_none(), "leaked {forbidden}");
    }
    assert!(
        serde_json::to_vec(event).expect("event bytes").len()
            <= libredev_types::prebuild_reinit::PREBUILD_REINIT_EVENT_MAX_BYTES
    );
}

/// Minimal SSE reader. `assert_quiet` requires the stream to remain open and
/// ignores only the retry preamble/comment heartbeats, never a data frame.
struct SseReader {
    response: reqwest::Response,
    buffer: Vec<u8>,
}

enum FrameRead {
    Frame(String),
    End,
    Timeout,
}

impl SseReader {
    fn new(response: reqwest::Response) -> Self {
        Self {
            response,
            buffer: Vec::new(),
        }
    }

    async fn read_frame(&mut self, duration: Duration) -> FrameRead {
        loop {
            if let Some(frame) = self.take_frame() {
                return FrameRead::Frame(frame);
            }
            match tokio::time::timeout(duration, self.response.chunk()).await {
                Err(_) => return FrameRead::Timeout,
                Ok(Err(error)) => panic!("SSE read failed: {error}"),
                Ok(Ok(None)) => return FrameRead::End,
                Ok(Ok(Some(chunk))) => self.buffer.extend_from_slice(&chunk),
            }
        }
    }

    async fn next_frame(&mut self) -> Option<String> {
        match self.read_frame(STREAM_TIMEOUT).await {
            FrameRead::Frame(frame) => Some(frame),
            FrameRead::End => None,
            FrameRead::Timeout => panic!("timed out waiting for SSE frame"),
        }
    }

    async fn next_data_frame(&mut self) -> Option<(Option<String>, serde_json::Value)> {
        loop {
            let frame = self.next_frame().await?;
            let Some(data) = field(&frame, "data") else {
                continue;
            };
            return Some((
                field(&frame, "id"),
                serde_json::from_str(&data).expect("JSON data frame"),
            ));
        }
    }

    async fn next_event_named(&mut self, name: &str) -> serde_json::Value {
        loop {
            let frame = self
                .next_frame()
                .await
                .unwrap_or_else(|| panic!("{name} frame expected"));
            if field(&frame, "event").as_deref() == Some(name) {
                return serde_json::from_str(&field(&frame, "data").expect("event data"))
                    .expect("event JSON");
            }
        }
    }

    async fn assert_quiet(&mut self, duration: Duration) {
        loop {
            match self.read_frame(duration).await {
                FrameRead::Timeout => return,
                FrameRead::End => panic!("stream ended while expected to remain open"),
                FrameRead::Frame(frame) => {
                    if let Some(data) = field(&frame, "data") {
                        panic!("unexpected data frame while quiet: {data}");
                    }
                }
            }
        }
    }

    fn take_frame(&mut self) -> Option<String> {
        let end = self.buffer.windows(2).position(|window| window == b"\n\n")?;
        let raw: Vec<u8> = self.buffer.drain(..end + 2).collect();
        Some(String::from_utf8_lossy(&raw[..raw.len() - 2]).into_owned())
    }
}

fn field(frame: &str, key: &str) -> Option<String> {
    frame.lines().find_map(|line| {
        let (name, value) = line.split_once(':')?;
        (name == key).then(|| value.strip_prefix(' ').unwrap_or(value).to_owned())
    })
}

#[tokio::test]
async fn agent_auth_and_workspace_binding_deny_anonymous_member_other_agent_and_cross_workspace() {
    let Some(fx) = Fixture::start("reinit-authz").await else {
        return;
    };
    let agent = fx.seed_agent("authorized", true, false).await;
    let claim = fx.seed_claim(&agent).await;
    fx.mark_emitted(&claim).await;
    let other_org = seed_org(&fx.pool, "foreign", Uuid::now_v7(), Uuid::now_v7()).await;
    let other = fx
        .seed_agent_in_org(&other_org, "other-agent", true, false)
        .await;
    let other_claim = fx.seed_claim_in_org(&other, &other_org).await;
    fx.mark_emitted(&other_claim).await;

    let (status, _) = Fixture::status(
        fx.reinit_request(0, None, "wait=true")
            .send()
            .await
            .expect("anonymous request"),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _) = Fixture::status(
        fx.reinit_request(0, Some(&fx.member_token), "wait=true")
            .send()
            .await
            .expect("member session request"),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "a workspace member session is not an agent credential"
    );
    let unknown = AgentToken::generate().expect("unknown agent token");
    let (status, _) = Fixture::status(
        fx.reinit_request(0, Some(unknown.as_str()), "wait=true")
            .send()
            .await
            .expect("unknown agent request"),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Another agent cannot name the first agent's workspace/owner/build.
    // Strict query rejection happens without reading or echoing that state.
    let query = format!(
        "wait=true&workspace_id={}&owner_id={}&build_id={}",
        agent.workspace_id, claim.owner_id, claim.build_id
    );
    let (status, body) = Fixture::status(
        fx.reinit_request(0, Some(&other.token), &query)
            .send()
            .await
            .expect("cross-workspace query"),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(!body.contains("prebuild_claimed"));
    assert!(!body.contains(&claim.owner_id.to_string()));

    // A valid UUID cursor from the other workspace is still tampering, not a
    // reason to fall back to replay or to disclose either event body.
    let (status, body) = Fixture::status(
        fx.reinit_request(0, Some(&other.token), "wait=true")
            .header("Last-Event-ID", claim.build_id.to_string())
            .send()
            .await
            .expect("cross-workspace cursor"),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(body.contains("invalid_cursor"));
    assert!(!body.contains("prebuild_claimed"));
    assert!(!body.contains(&claim.owner_id.to_string()));
    assert!(!body.contains(&other_claim.owner_id.to_string()));

    // The derived owner agent is authorized and receives its own row event.
    let mut reader = SseReader::new(fx.open_reinit(0, &agent.token, "wait=true", None).await);
    let (id, event) = reader.next_data_frame().await.expect("authorized event");
    assert_eq!(id.as_deref(), Some(claim.build_id.to_string().as_str()));
    assert_event(&event, &agent, &claim);
    assert!(reader.next_frame().await.is_none());
    fx.wait_idle(0).await;
    sqlx::query("UPDATE workspace_agents SET deleted_at = now() WHERE id = $1")
        .bind(agent.agent_id)
        .execute(&fx.pool)
        .await
        .expect("revoke agent");
    let (status, _) = Fixture::status(
        fx.reinit_request(0, Some(&agent.token), "wait=true")
            .send()
            .await
            .expect("revoked agent request"),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    fx.finish().await;
}

#[tokio::test]
async fn credential_rotation_ends_the_old_stream_before_any_further_event_read() {
    let Some(fx) = Fixture::start("reinit-rotation").await else {
        return;
    };
    let agent = fx.seed_agent("rotation", true, false).await;
    let claim = fx.seed_claim(&agent).await;
    let mut old_reader = SseReader::new(fx.open_reinit(0, &agent.token, "wait=true", None).await);
    let new_token = AgentToken::generate().expect("rotated agent token");
    let new_hash = fx.keyring.hash(&new_token).expect("hash rotated token");
    sqlx::query("UPDATE workspace_agents SET auth_token_hash = $2 WHERE id = $1")
        .bind(agent.agent_id)
        .bind(new_hash)
        .execute(&fx.pool)
        .await
        .expect("rotate credential verifier");
    wake::publish_local(
        &Topic::prebuild_reinit(claim.workspace_id),
        &wake::prebuild_reinit(claim.workspace_id, claim.build_id),
    )
    .await;
    let resync = old_reader.next_event_named("resync").await;
    assert_eq!(resync["reason"], "workspace-changed");
    assert!(old_reader.next_frame().await.is_none());
    fx.wait_idle(0).await;

    let (status, _) = Fixture::status(
        fx.reinit_request(0, Some(&agent.token), "wait=true")
            .send()
            .await
            .expect("old credential after rotation"),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let mut new_reader =
        SseReader::new(fx.open_reinit(0, new_token.as_str(), "wait=true", None).await);
    fx.emit_local(&claim).await;
    let (id, event) = new_reader.next_data_frame().await.expect("rotated credential event");
    assert_eq!(id.as_deref(), Some(claim.build_id.to_string().as_str()));
    assert_event(&event, &agent, &claim);
    assert!(new_reader.next_frame().await.is_none());
    fx.finish().await;
}

#[tokio::test]
async fn strict_query_and_cursor_reject_malformed_tampered_and_duplicate_inputs() {
    let Some(fx) = Fixture::start("reinit-inputs").await else {
        return;
    };
    let agent = fx.seed_agent("inputs", true, false).await;
    let claim = fx.seed_claim(&agent).await;
    fx.mark_emitted(&claim).await;

    for query in [
        "",
        "wait",
        "wait=yes",
        "wait=true&wait=false",
        "wait=true&workspace_id=00000000-0000-0000-0000-000000000000",
        "wait=true&agent_id=00000000-0000-0000-0000-000000000000",
        "wait=true&build_id=00000000-0000-0000-0000-000000000000",
        "wait=true&owner_id=00000000-0000-0000-0000-000000000000",
    ] {
        let (status, body) = Fixture::status(
            fx.reinit_request(0, Some(&agent.token), query)
                .send()
                .await
                .expect("strict query request"),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "accepted query {query:?}");
        assert!(!body.contains("prebuild_claimed"));
    }

    let malformed = vec![
        String::new(),
        "not-a-uuid".to_owned(),
        "00000000-0000-0000-0000-000000000000".to_owned(),
        claim.build_id.to_string().to_uppercase(),
        "x".repeat(255),
        Uuid::now_v7().to_string(),
    ];
    for cursor in malformed {
        let (status, body) = Fixture::status(
            fx.reinit_request(0, Some(&agent.token), "wait=true")
                .header("Last-Event-ID", cursor.clone())
                .send()
                .await
                .expect("cursor request"),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "accepted cursor {cursor:?}");
        assert!(body.contains("invalid_cursor"));
        assert!(!body.contains("prebuild_claimed"));
    }
    let mut duplicate_request = fx
        .reinit_request(0, Some(&agent.token), "wait=true")
        .build()
        .expect("build duplicate cursor request");
    duplicate_request.headers_mut().append(
        "Last-Event-ID",
        HeaderValue::from_str(&claim.build_id.to_string()).expect("first cursor"),
    );
    duplicate_request.headers_mut().append(
        "Last-Event-ID",
        HeaderValue::from_str(&claim.build_id.to_string()).expect("second cursor"),
    );
    let (status, _) = Fixture::status(
        reqwest::Client::new()
            .execute(duplicate_request)
            .await
            .expect("duplicate cursor request"),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    fx.finish().await;
}

#[tokio::test]
async fn initial_replay_and_matching_resume_each_deliver_the_same_identity_once() {
    let Some(fx) = Fixture::start("reinit-replay").await else {
        return;
    };
    let agent = fx.seed_agent("replay", true, false).await;
    let claim = fx.seed_claim(&agent).await;
    fx.mark_emitted(&claim).await;

    for _ in 0..2 {
        // Each new no-cursor connection gets one durable replay; neither gets
        // a second event from duplicate local/HA hints or a payload seq.
        let mut reader = SseReader::new(fx.open_reinit(0, &agent.token, "wait=true", None).await);
        let (id, event) = reader.next_data_frame().await.expect("durable replay");
        assert_eq!(id.as_deref(), Some(claim.build_id.to_string().as_str()));
        assert_event(&event, &agent, &claim);
        assert!(
            reader.next_frame().await.is_none(),
            "wait=true closes after its one seed"
        );
        fx.wait_idle(0).await;
    }

    // Matching resume is at-least-once recovery for a crash before the P1
    // marker write: exactly the same identity/body arrives once, never a new
    // sequence and never a second frame on that connection.
    let mut resumed = SseReader::new(
        fx.open_reinit(0, &agent.token, "wait=true", Some(claim.build_id))
            .await,
    );
    let (id, event) = resumed.next_data_frame().await.expect("matching resume replay");
    assert_eq!(id.as_deref(), Some(claim.build_id.to_string().as_str()));
    assert_event(&event, &agent, &claim);
    assert!(resumed.next_frame().await.is_none());
    fx.wait_idle(0).await;
    fx.finish().await;
}

#[tokio::test]
async fn pending_subscribe_waits_for_commit_then_local_duplicates_deliver_once() {
    let Some(fx) = Fixture::start("reinit-local").await else {
        return;
    };
    let agent = fx.seed_agent("local", true, false).await;
    let mut reader = SseReader::new(fx.open_reinit(0, &agent.token, "wait=true", None).await);
    reader.assert_quiet(SHORT).await;

    // Intent and even job success alone are not emission and produce no event.
    let claim = fx.seed_claim(&agent).await;
    reader.assert_quiet(SHORT).await;
    sqlx::query("UPDATE provisioner_jobs SET completed_at = now(), error = '' WHERE id = $1")
        .bind(claim.job_id)
        .execute(&fx.pool)
        .await
        .expect("terminalize without projection/emission");
    reader.assert_quiet(SHORT).await;

    fx.emit_local(&claim).await;
    let (id, event) = reader.next_data_frame().await.expect("local emission");
    assert_eq!(id.as_deref(), Some(claim.build_id.to_string().as_str()));
    assert_event(&event, &agent, &claim);
    assert!(reader.next_frame().await.is_none());
    for _ in 0..8 {
        wake::publish_local(
            &Topic::prebuild_reinit(claim.workspace_id),
            &wake::prebuild_reinit(claim.workspace_id, claim.build_id),
        )
        .await;
    }
    fx.finish().await;
}

#[tokio::test]
async fn wait_false_has_no_handler_time_seed_but_live_wakes_flow_and_deduplicate() {
    let Some(mut fx) = Fixture::start("reinit-listen").await else {
        return;
    };
    // A long backup interval makes the no-initial-seed assertion deterministic;
    // local publish still reaches this PG backend through process-local fanout.
    let replica = fx.start_pg_replica().await;
    let agent = fx.seed_agent("listen", true, false).await;
    let claim = fx.seed_claim(&agent).await;
    fx.mark_emitted(&claim).await;
    let mut reader = SseReader::new(
        fx.open_reinit(replica, &agent.token, "wait=false", None)
            .await,
    );
    // The handler performed no initial durable read/seed. Subsequent wake or
    // backup passes are live listens, not handler-time replay.
    reader.assert_quiet(SHORT).await;
    wake::publish_local(
        &Topic::prebuild_reinit(claim.workspace_id),
        &wake::prebuild_reinit(claim.workspace_id, claim.build_id),
    )
    .await;
    for _ in 0..7 {
        wake::publish_local(
            &Topic::prebuild_reinit(claim.workspace_id),
            &wake::prebuild_reinit(claim.workspace_id, claim.build_id),
        )
        .await;
    }
    let (id, event) = reader.next_data_frame().await.expect("live listen event");
    assert_eq!(id.as_deref(), Some(claim.build_id.to_string().as_str()));
    assert_event(&event, &agent, &claim);
    // wait=false stays open, while repeated wakes and backup reads dedup by
    // the claim build cursor rather than inventing a payload sequence.
    reader.assert_quiet(SHORT).await;
    drop(reader);
    fx.wait_idle(replica).await;

    // A matching live resume also replays the same identity once after a
    // pre-marker crash; it is not suppressed as already handled.
    let mut resumed = SseReader::new(
        fx.open_reinit(
            replica,
            &agent.token,
            "wait=false",
            Some(claim.build_id),
        )
        .await,
    );
    resumed.assert_quiet(SHORT).await;
    wake::publish_local(
        &Topic::prebuild_reinit(claim.workspace_id),
        &wake::prebuild_reinit(claim.workspace_id, claim.build_id),
    )
    .await;
    let (id, event) = resumed.next_data_frame().await.expect("live resume replay");
    assert_eq!(id.as_deref(), Some(claim.build_id.to_string().as_str()));
    assert_event(&event, &agent, &claim);
    resumed.assert_quiet(SHORT).await;
    fx.finish().await;
}

#[tokio::test]
async fn terminal_conflicts_failure_supersede_legacy_and_midstream_end_are_honest() {
    let Some(fx) = Fixture::start("reinit-terminal").await else {
        return;
    };
    let ordinary = fx.seed_agent("ordinary", false, false).await;
    let (status, body) = Fixture::status(
        fx.reinit_request(0, Some(&ordinary.token), "wait=true")
            .send()
            .await
            .expect("ordinary workspace"),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert!(body.contains("not_prebuilt"));

    let failed = fx.seed_agent("failed", true, false).await;
    let failed_claim = fx.seed_claim(&failed).await;
    let mut failed_reader =
        SseReader::new(fx.open_reinit(0, &failed.token, "wait=true", None).await);
    fx.fail_local(&failed_claim).await;
    let resync = failed_reader.next_event_named("resync").await;
    assert_eq!(resync["reason"], "claim_build_failed");
    assert!(failed_reader.next_frame().await.is_none());
    fx.wait_idle(0).await;
    let (status, body) = Fixture::status(
        fx.reinit_request(0, Some(&failed.token), "wait=true")
            .send()
            .await
            .expect("fresh failed request"),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert!(body.contains("claim_build_failed"));

    let superseded = fx.seed_agent("superseded", true, false).await;
    let superseded_claim = fx.seed_claim(&superseded).await;
    let mut superseded_reader =
        SseReader::new(fx.open_reinit(0, &superseded.token, "wait=true", None).await);
    fx.seed_later_build(&superseded, 3).await;
    wake::publish_local(
        &Topic::prebuild_reinit(superseded_claim.workspace_id),
        &wake::prebuild_reinit(superseded_claim.workspace_id, superseded_claim.build_id),
    )
    .await;
    let resync = superseded_reader.next_event_named("resync").await;
    assert_eq!(resync["reason"], "already_handled");
    assert!(superseded_reader.next_frame().await.is_none());
    fx.wait_idle(0).await;
    // Even a later emission cannot overtake the derived supersede.
    fx.mark_emitted(&superseded_claim).await;
    let (status, body) = Fixture::status(
        fx.reinit_request(0, Some(&superseded.token), "wait=true")
            .send()
            .await
            .expect("superseded request"),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert!(body.contains("already_handled"));

    let legacy = fx.seed_agent("legacy", false, false).await;
    fx.seed_later_build(&legacy, 2).await;
    sqlx::query("UPDATE workspaces SET is_prebuild_claim = TRUE WHERE id = $1")
        .bind(legacy.workspace_id)
        .execute(&fx.pool)
        .await
        .expect("legacy claim flag");
    let (status, body) = Fixture::status(
        fx.reinit_request(0, Some(&legacy.token), "wait=true")
            .send()
            .await
            .expect("legacy claim"),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert!(body.contains("already_handled"));
    fx.finish().await;
}

#[tokio::test]
async fn rollback_is_invisible_then_commit_delivers_local_and_raw_notify() {
    let Some(fx) = Fixture::start("reinit-commit").await else {
        return;
    };
    let agent = fx.seed_agent("commit", true, false).await;
    let claim = fx.seed_claim(&agent).await;
    let mut raw = fx.listen(&claim).await;
    let mut reader = SseReader::new(fx.open_reinit(0, &agent.token, "wait=true", None).await);

    fx.emit_transactional(&claim, false).await;
    assert_no_payload(&mut raw).await;
    reader.assert_quiet(SHORT).await;
    let pending: bool = sqlx::query_scalar(
        "SELECT emitted_at IS NULL AND terminal_status IS NULL
           FROM prebuild_claim_reinits WHERE workspace_id = $1",
    )
    .bind(claim.workspace_id)
    .fetch_one(&fx.pool)
    .await
    .expect("pending row after rollback");
    assert!(pending);

    fx.emit_transactional(&claim, true).await;
    let payload = next_payload(&mut raw, &claim).await;
    assert_identity_wake(&payload, &claim);
    let (id, event) = reader.next_data_frame().await.expect("committed event");
    assert_eq!(id.as_deref(), Some(claim.build_id.to_string().as_str()));
    assert_event(&event, &agent, &claim);
    assert!(reader.next_frame().await.is_none());
    assert_no_payload(&mut raw).await;
    fx.finish().await;
}

#[tokio::test]
async fn raw_cross_replica_notify_drives_pg_replica_without_local_publish() {
    let Some(mut fx) = Fixture::start("reinit-ha").await else {
        return;
    };
    let second = fx.start_pg_replica().await;
    let agent = fx.seed_agent("ha", true, false).await;
    let claim = fx.seed_claim(&agent).await;
    let mut raw = fx.listen(&claim).await;
    assert_eq!(
        fx.replicas[second].hub.options().backup_poll_interval,
        Duration::from_secs(30)
    );
    let mut ha_reader =
        SseReader::new(fx.open_reinit(second, &agent.token, "wait=true", None).await);
    // Let the second replica's subscribe command reach its LISTEN supervisor.
    tokio::time::sleep(Duration::from_millis(100)).await;

    fx.emit_raw(&claim).await;
    let payload = next_payload(&mut raw, &claim).await;
    assert_identity_wake(&payload, &claim);
    let (id, event) = ha_reader
        .next_data_frame()
        .await
        .expect("raw NOTIFY drives second replica");
    assert_eq!(id.as_deref(), Some(claim.build_id.to_string().as_str()));
    assert_event(&event, &agent, &claim);
    assert!(ha_reader.next_frame().await.is_none());
    fx.finish().await;
}

#[tokio::test]
async fn bounded_wake_burst_and_backup_poll_recover_without_duplicate_frames() {
    let Some(fx) = Fixture::start("reinit-bounded").await else {
        return;
    };
    assert_eq!(fx.replicas[0].hub.options().wake_relay_capacity, 2);
    assert_eq!(fx.replicas[0].hub.options().sse_writer_capacity, 4);
    let agent = fx.seed_agent("bounded", true, false).await;
    let claim = fx.seed_claim(&agent).await;
    let mut reader = SseReader::new(fx.open_reinit(0, &agent.token, "wait=true", None).await);
    assert_eq!(fx.replicas[0].hub.pubsub().health().subscribers, 1);
    let topic = Topic::prebuild_reinit(claim.workspace_id);
    let payload = wake::prebuild_reinit(claim.workspace_id, claim.build_id);
    let burst = tokio::time::Instant::now();
    for _ in 0..64 {
        tokio::time::timeout(
            Duration::from_secs(1),
            fx.replicas[0].hub.pubsub().publish(&topic, &payload),
        )
        .await
        .expect("bounded publish never blocks")
        .expect("publish wake");
    }
    assert!(burst.elapsed() < Duration::from_secs(1));
    // Let the finite queues drain. The following durable emission has no new
    // publish at all, so only the backup poll can discover it.
    tokio::time::sleep(Duration::from_millis(500)).await;
    fx.mark_emitted(&claim).await;
    let (id, event) = reader
        .next_data_frame()
        .await
        .expect("backup poll recovers lost/coalesced wakes");
    assert_eq!(id.as_deref(), Some(claim.build_id.to_string().as_str()));
    assert_event(&event, &agent, &claim);
    assert!(reader.next_frame().await.is_none());
    fx.finish().await;
}

#[tokio::test]
async fn payload_redaction_and_existing_notification_stream_regressions() {
    let Some(fx) = Fixture::start("reinit-regression").await else {
        return;
    };
    let secret_shaped_name = "token-plaintext-ciphertext-secret";
    let agent = fx.seed_agent(secret_shaped_name, true, false).await;
    let claim = fx.seed_claim(&agent).await;
    fx.mark_emitted(&claim).await;
    let mut reader = SseReader::new(fx.open_reinit(0, &agent.token, "wait=true", None).await);
    let (_, event) = reader.next_data_frame().await.expect("redacted event");
    assert_event(&event, &agent, &claim);
    let wire = event.to_string();
    let forbidden_values = [
        secret_shaped_name.to_owned(),
        agent.token.clone(),
        "plaintext".to_owned(),
        "ciphertext".to_owned(),
        "seq".to_owned(),
    ];
    for forbidden in &forbidden_values {
        assert!(!wire.contains(forbidden.as_str()), "leaked {forbidden}: {wire}");
    }

    // An ordinary owner wake neither opens nor emits on the reinit topic.
    let pending = fx.seed_agent("ordinary-wake", true, false).await;
    let pending_claim = fx.seed_claim(&pending).await;
    let mut pending_reader =
        SseReader::new(fx.open_reinit(0, &pending.token, "wait=true", None).await);
    wake::publish_local(
        &Topic::workspace_owner(pending_claim.owner_id),
        &wake::workspace_build(pending.workspace_id, pending.build_id, 1),
    )
    .await;
    pending_reader.assert_quiet(SHORT).await;

    // The pre-existing self-scoped notification SSE still authenticates,
    // baselines, wakes, refetches, and frames normally on the same router.
    let response = reqwest::Client::new()
        .get(fx.url(0, "/api/v1/notifications/stream"))
        .bearer_auth(&fx.member_token)
        .header("accept", "text/event-stream")
        .send()
        .await
        .expect("open ordinary notification stream");
    assert_eq!(response.status(), StatusCode::OK);
    let mut notifications = SseReader::new(response);
    let inbox_id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO inbox_notifications (id, user_id, template_name, title, content, actions)
         VALUES ($1, $2, 'build_completed', 'done', 'workspace finished', '[]'::jsonb)",
    )
    .bind(inbox_id)
    .bind(fx.member_id)
    .execute(&fx.pool)
    .await
    .expect("seed ordinary notification");
    fx.replicas[0]
        .hub
        .pubsub()
        .publish(&Topic::notification(fx.member_id), b"wake")
        .await
        .expect("ordinary notification wake");
    let (id, event) = notifications
        .next_data_frame()
        .await
        .expect("ordinary notification delivery");
    assert_eq!(id.as_deref(), Some(inbox_id.to_string().as_str()));
    assert_eq!(event["template_name"], "build_completed");
    fx.finish().await;
}

#[tokio::test]
async fn capacity_and_drain_are_honest_and_release_the_stream() {
    let Some(fx) = Fixture::start("reinit-drain").await else {
        return;
    };
    let agent = fx.seed_agent("drain", true, false).await;
    let mut reader = SseReader::new(fx.open_reinit(0, &agent.token, "wait=true", None).await);
    let (status, _) = Fixture::status(
        fx.reinit_request(0, Some(&agent.token), "wait=true")
            .send()
            .await
            .expect("over-cap request"),
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);

    fx.replicas[0].state.drain.mark_draining();
    fx.replicas[0].hub.registry().close_all();
    let resync = reader.next_event_named("resync").await;
    assert_eq!(resync["reason"], "connection-drain");
    assert!(reader.next_frame().await.is_none());
    let (status, _) = Fixture::status(
        fx.reinit_request(0, Some(&agent.token), "wait=true")
            .send()
            .await
            .expect("post-drain request"),
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    fx.finish().await;
}
