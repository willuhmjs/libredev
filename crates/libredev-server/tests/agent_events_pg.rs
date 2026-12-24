//! Agent-connection watch acceptance tests (lane: agent-connection-watch).
//!
//! Postgres scenarios on the `realtime_ha.rs` harness (container held for
//! the fixture's whole life) prove the parts of
//! `GET /workspaces/{id}/agent-events` that need real rows and a live
//! stream: cross-workspace RBAC at connect time, the hello/heartbeat/close/
//! lease-expiry transition vocabulary driven by wakes, current-state resume,
//! the backup poll carrying lost wakes, per-pass re-authorization ending a
//! stream whose access moved (with the reconnect then refused), and the
//! terminal drain resync.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::http::StatusCode;
use libredev_db::{FreshDb, MigrateDirection, TestPg, bundled_migrations, migrate};
use libredev_server::authn::store::{Amr, AuthMethod, AuthStore, Role};
use libredev_server::authn::{AuthService, InMemoryAuthStore};
use libredev_server::realtime::pubsub::Publisher as _;
use libredev_server::realtime::{RealtimeHub, RealtimeOptions, Topic};
use libredev_server::{AppState, realtime};
use sqlx::postgres::PgPoolOptions;
use tower_http::add_extension::AddExtensionLayer;
use uuid::Uuid;

struct Fixture {
    pg: TestPg,
    fresh: FreshDb,
    pool: sqlx::PgPool,
    addr: SocketAddr,
    session_token: String,
    server: tokio::task::JoinHandle<()>,
    hub: RealtimeHub,
    state: AppState,
    user_id: Uuid,
    organization_id: Uuid,
    template_id: Uuid,
    version_id: Uuid,
}

impl Fixture {
    async fn start(tag: &str, options: RealtimeOptions) -> Option<Self> {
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

        let config = libredev_config::Deployment {
            access_url: Some(url::Url::parse("http://control.test/").expect("access url")),
            ..libredev_config::Deployment::default()
        };
        let auth_store = Arc::new(InMemoryAuthStore::new());
        let auth = AuthService::with_store(auth_store.clone(), &config);
        let auth_user = auth_store
            .create_user(
                "ada@example.com",
                "ada",
                "not-a-password-hash",
                Role::Member,
            )
            .await
            .expect("create auth user");
        let issued = auth
            .issue_session(&auth_user, AuthMethod::Password, Amr::PWD, false)
            .await
            .expect("issue session");

        let user_id = auth_user.id;
        let organization_id = Uuid::now_v7();
        let template_id = Uuid::now_v7();
        let version_id = Uuid::now_v7();
        let import_job_id = Uuid::now_v7();
        sqlx::query("INSERT INTO users (id, username, email, status) VALUES ($1, 'ada', 'ada@example.com', 'active')")
            .bind(user_id)
            .execute(&pool)
            .await
            .expect("seed user");
        sqlx::query("INSERT INTO organization_members (user_id, organization_id) VALUES ($1, $2)")
            .bind(user_id)
            .bind(organization_id)
            .execute(&pool)
            .await
            .expect("seed membership");
        sqlx::query(
            "INSERT INTO provisioner_jobs
                 (id, organization_id, initiator_id, job_type, provisioner, input,
                  workspace_tags, completed_at)
             VALUES ($1, $2, $2, 'template_version_import', 'terraform', '{}'::jsonb,
                     '{\"scope\": \"organization\"}'::jsonb, now())",
        )
        .bind(import_job_id)
        .bind(organization_id)
        .execute(&pool)
        .await
        .expect("seed import job");
        let source_file_id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO files (id, hash, created_by, mimetype, data, kind) \
             VALUES ($1, $2, $3, 'application/x-tar', $4, 0)",
        )
        .bind(source_file_id)
        .bind(format!("seed-{version_id}"))
        .bind(user_id)
        .bind(b"seed-source-archive".to_vec())
        .execute(&pool)
        .await
        .expect("seed source file");
        sqlx::query(
            "INSERT INTO template_versions
                 (id, template_id, organization_id, name, created_by, import_job_id,
                  source_file_id)
             VALUES ($1, $2, $3, 'v1', $4, $5, $6)",
        )
        .bind(version_id)
        .bind(template_id)
        .bind(organization_id)
        .bind(user_id)
        .bind(import_job_id)
        .bind(source_file_id)
        .execute(&pool)
        .await
        .expect("seed version");
        sqlx::query(
            "INSERT INTO templates
                 (id, organization_id, name, provisioner, active_version_id, created_by)
             VALUES ($1, $2, 'dev', 'terraform', $3, $4)",
        )
        .bind(template_id)
        .bind(organization_id)
        .bind(version_id)
        .bind(user_id)
        .execute(&pool)
        .await
        .expect("seed template");

        let hub = RealtimeHub::in_memory(options);
        let mut state = AppState::new(config)
            .with_realtime(hub.clone())
            .with_auth(auth.clone());
        state.db = Some(pool.clone());
        let app = Router::new()
            .nest(
                "/api/v1",
                realtime::routes()
                    .layer(AddExtensionLayer::new(auth))
                    .with_state(state.clone()),
            )
            .with_state(state.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind test listener");
        let addr = listener.local_addr().expect("listener address");
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        Some(Self {
            pg,
            fresh,
            pool,
            addr,
            session_token: issued.token,
            server,
            hub,
            state,
            user_id,
            organization_id,
            template_id,
            version_id,
        })
    }

    async fn finish(self) {
        let Self {
            pg: _pg,
            fresh,
            pool,
            server,
            ..
        } = self;
        server.abort();
        pool.close().await;
        fresh.destroy().await.expect("drop test database");
    }

    fn url(&self, path: &str) -> String {
        format!("http://{}{path}", self.addr)
    }

    /// Open an SSE stream; returns the streaming response for frame reads.
    async fn sse_open(&self, path: &str, last_event_id: Option<Uuid>) -> reqwest::Response {
        let mut request = reqwest::Client::new()
            .get(self.url(path))
            .bearer_auth(&self.session_token)
            .header("accept", "text/event-stream");
        if let Some(cursor) = last_event_id {
            request = request.header("last-event-id", cursor.to_string());
        }
        let response = request.send().await.expect("sse request");
        assert_eq!(response.status(), StatusCode::OK, "stream must open");
        response
    }

    async fn sse_status(&self, path: &str) -> StatusCode {
        reqwest::Client::new()
            .get(self.url(path))
            .bearer_auth(&self.session_token)
            .header("accept", "text/event-stream")
            .send()
            .await
            .expect("request")
            .status()
    }

    async fn seed_workspace(&self, name: &str, organization_id: Uuid, owner_id: Uuid) -> Uuid {
        let id = Uuid::now_v7();
        sqlx::query("INSERT INTO workspaces (id, organization_id, owner_id, template_id, name) VALUES ($1, $2, $3, $4, $5)")
            .bind(id)
            .bind(organization_id)
            .bind(owner_id)
            .bind(self.template_id)
            .bind(name)
            .execute(&self.pool)
            .await
            .expect("seed workspace");
        id
    }

    /// Seed one build (with its provisioner job) for `workspace`; returns
    /// the build's job id so agents can hang off the same job's resource.
    async fn seed_build(&self, workspace: Uuid, organization_id: Uuid, build_number: i32) -> Uuid {
        let job_id = Uuid::now_v7();
        let build_id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO provisioner_jobs (id, organization_id, initiator_id, job_type, provisioner, input)
             VALUES ($1, $2, $3, 'workspace_build', 'terraform', '{}')",
        )
        .bind(job_id)
        .bind(organization_id)
        .bind(self.user_id)
        .execute(&self.pool)
        .await
        .expect("seed build job");
        sqlx::query(
            "INSERT INTO workspace_builds
                 (id, workspace_id, template_version_id, build_number, transition,
                  initiator_id, job_id)
             VALUES ($1, $2, $3, $4, 'start', $5, $6)",
        )
        .bind(build_id)
        .bind(workspace)
        .bind(self.version_id)
        .bind(build_number)
        .bind(self.user_id)
        .bind(job_id)
        .execute(&self.pool)
        .await
        .expect("seed build");
        job_id
    }

    /// Seed an agent on the build job's resource — the same row chain the
    /// agent control plane walks (`resource -> job -> build -> workspace`).
    async fn seed_agent(&self, job_id: Uuid, name: &str, connection_timeout_s: i32) -> Uuid {
        let resource_id: Uuid = sqlx::query_scalar(
            "INSERT INTO workspace_resources (job_id, transition, type, name) \
             VALUES ($1, 'start', 'docker_container', $2) RETURNING id",
        )
        .bind(job_id)
        .bind(name)
        .fetch_one(&self.pool)
        .await
        .expect("seed resource");
        let agent_id: Uuid = sqlx::query_scalar(
            "INSERT INTO workspace_agents (resource_id, name, auth_token_hash, architecture, \
             operating_system, connection_timeout_s) \
             VALUES ($1, $2, '\\x00'::bytea, 'amd64', 'linux', $3) RETURNING id",
        )
        .bind(resource_id)
        .bind(name)
        .bind(connection_timeout_s)
        .fetch_one(&self.pool)
        .await
        .expect("seed agent");
        agent_id
    }

    /// Simulate the hello handler's committed row write plus its wake (the
    /// handler publishes on the workspace owner's channel post-write).
    async fn hello_from(&self, agent_id: Uuid, owner_id: Uuid) {
        sqlx::query(
            "UPDATE workspace_agents
                SET first_connected_at = COALESCE(first_connected_at, now()),
                    last_connected_at = now(), disconnected_at = NULL, updated_at = now()
              WHERE id = $1",
        )
        .bind(agent_id)
        .execute(&self.pool)
        .await
        .expect("simulate hello write");
        self.wake(owner_id, agent_id, "hello").await;
    }

    async fn heartbeat_from(&self, agent_id: Uuid, owner_id: Uuid) {
        sqlx::query(
            "UPDATE workspace_agents
                SET last_connected_at = now() + INTERVAL '1 millisecond', disconnected_at = NULL, updated_at = now()
              WHERE id = $1",
        )
        .bind(agent_id)
        .execute(&self.pool)
        .await
        .expect("simulate heartbeat write");
        self.wake(owner_id, agent_id, "heartbeat").await;
    }

    async fn close_from(&self, agent_id: Uuid, owner_id: Uuid) {
        sqlx::query(
            "UPDATE workspace_agents SET disconnected_at = now(), updated_at = now() WHERE id = $1",
        )
        .bind(agent_id)
        .execute(&self.pool)
        .await
        .expect("simulate close write");
        self.wake(owner_id, agent_id, "close").await;
    }

    /// Deliver a wake exactly like `agents::handlers::publish_agent_watch`
    /// does through the process wake registry.
    async fn wake(&self, owner_id: Uuid, agent_id: Uuid, change: &str) {
        let payload = serde_json::json!({
            "agent_id": agent_id,
            "change": change,
        })
        .to_string();
        self.hub
            .pubsub()
            .publish(&Topic::workspace_owner(owner_id), payload.as_bytes())
            .await
            .expect("publish agent wake");
    }
}

/// Minimal SSE frame reader (same shape as `realtime_ha.rs`): yields data
/// frames as `(id, json)`, named frames on demand; comment heartbeats and
/// the `retry:` preamble are skipped.
struct SseReader {
    response: reqwest::Response,
    buffer: Vec<u8>,
}

impl SseReader {
    fn new(response: reqwest::Response) -> Self {
        Self {
            response,
            buffer: Vec::new(),
        }
    }

    async fn next_data_frame(&mut self) -> Option<(Option<String>, serde_json::Value)> {
        loop {
            if let Some(frame) = self.take_frame() {
                let Some(data) = field(&frame, "data") else {
                    continue;
                };
                return Some((
                    field(&frame, "id"),
                    serde_json::from_str(&data).expect("json data"),
                ));
            }
            match tokio::time::timeout(Duration::from_secs(10), self.response.chunk())
                .await
                .expect("stream must keep delivering within 10s")
                .expect("read stream chunk")
            {
                Some(chunk) => self.buffer.extend_from_slice(&chunk),
                None => return None,
            }
        }
    }

    async fn next_event_named(&mut self, name: &str) -> serde_json::Value {
        loop {
            let frame = self
                .next_frame()
                .await
                .unwrap_or_else(|| panic!("{name} frame expected"));
            if field(&frame, "event").as_deref() == Some(name) {
                return serde_json::from_str(&field(&frame, "data").expect("resync data"))
                    .expect("resync json");
            }
        }
    }

    async fn next_frame(&mut self) -> Option<String> {
        loop {
            if let Some(frame) = self.take_frame() {
                return Some(frame);
            }
            match tokio::time::timeout(Duration::from_secs(10), self.response.chunk())
                .await
                .expect("stream must keep delivering within 10s")
                .expect("read stream chunk")
            {
                Some(chunk) => self.buffer.extend_from_slice(&chunk),
                None => return None,
            }
        }
    }

    fn take_frame(&mut self) -> Option<String> {
        let end = self.buffer.windows(2).position(|w| w == b"\n\n")?;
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

fn json_str(value: &serde_json::Value, key: &str) -> &str {
    value[key].as_str().unwrap_or_else(|| panic!("{key} missing"))
}

#[tokio::test]
async fn agent_events_denies_non_members() {
    // Cross-workspace authorization: the watch RBAC mirrors
    // `GET /workspaces/{id}` — invisible workspaces answer 404.
    let Some(fx) = Fixture::start("agent-events-rbac", RealtimeOptions::default()).await else {
        return;
    };
    let other_org = Uuid::now_v7();
    let other_user = Uuid::now_v7();
    sqlx::query("INSERT INTO users (id, username, email, status) VALUES ($1, 'bob', 'bob@example.com', 'active')")
        .bind(other_user)
        .execute(&fx.pool)
        .await
        .expect("seed bob");
    let workspace = fx.seed_workspace("hidden", other_org, other_user).await;
    let status = fx
        .sse_status(&format!("/api/v1/workspaces/{workspace}/agent-events"))
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "existence never leaks");
    fx.finish().await;
}

#[tokio::test]
async fn agent_events_streams_hello_heartbeat_close_and_lease_expiry() {
    let Some(fx) = Fixture::start(
        "agent-events-transitions",
        RealtimeOptions::default(),
    )
    .await else {
        return;
    };
    let workspace = fx
        .seed_workspace("live", fx.organization_id, fx.user_id)
        .await;
    let job_id = fx.seed_build(workspace, fx.organization_id, 1).await;
    let hello_agent = fx.seed_agent(job_id, "agent-a", 0).await;
    // A never-connected agent with a real connection budget: its lease
    // expiry is a time-derived transition (no producer, no write needed).
    let late_agent = fx.seed_agent(job_id, "agent-b", 3_600).await;

    let mut reader = SseReader::new(
        fx.sse_open(
            &format!("/api/v1/workspaces/{workspace}/agent-events"),
            None,
        )
        .await,
    );
    // Initial replay: every watched agent's current state, cause baseline.
    for name in ["agent-a", "agent-b"] {
        let (cursor, data) = reader.next_data_frame().await.expect("baseline");
        assert!(cursor.expect("every frame carries a cursor").parse::<Uuid>().is_ok());
        assert_eq!(json_str(&data, "cause"), "baseline");
        assert_eq!(json_str(&data, "agent_name"), name);
        assert_eq!(json_str(&data, "status"), "connecting");
        assert_eq!(data["connected"], serde_json::json!(false));
    }

    // hello: the liveness stamps land, the wake streams the transition.
    fx.hello_from(hello_agent, fx.user_id).await;
    let (_, data) = reader.next_data_frame().await.expect("hello event");
    assert_eq!(data["agent_id"], hello_agent.to_string());
    assert_eq!(json_str(&data, "cause"), "hello");
    assert_eq!(json_str(&data, "status"), "connected");
    assert_eq!(data["connected"], serde_json::json!(true));

    // heartbeat: connected and the lease stamp moved.
    fx.heartbeat_from(hello_agent, fx.user_id).await;
    let (_, data) = reader.next_data_frame().await.expect("heartbeat event");
    assert_eq!(data["agent_id"], hello_agent.to_string());
    assert_eq!(json_str(&data, "cause"), "heartbeat");
    assert_eq!(json_str(&data, "status"), "connected");

    // close: the intentional exit flips the projection to disconnected.
    fx.close_from(hello_agent, fx.user_id).await;
    let (_, data) = reader.next_data_frame().await.expect("close event");
    assert_eq!(data["agent_id"], hello_agent.to_string());
    assert_eq!(json_str(&data, "cause"), "close");
    assert_eq!(json_str(&data, "status"), "disconnected");
    assert_eq!(data["connected"], serde_json::json!(false));
    assert!(data["disconnected_at"].is_string());

    // lease expiry: the never-connected agent's window elapsed (the row
    // write here stands in for wall-clock time passing; the derived
    // `timeout` status is what the pump diffs).
    sqlx::query("UPDATE workspace_agents SET created_at = now() - INTERVAL '2 hours' WHERE id = $1")
        .bind(late_agent)
        .execute(&fx.pool)
        .await
        .expect("age the late agent past its connection budget");
    fx.wake(fx.user_id, late_agent, "hello").await;
    let (_, data) = reader.next_data_frame().await.expect("lease expiry event");
    assert_eq!(data["agent_id"], late_agent.to_string());
    assert_eq!(json_str(&data, "cause"), "lease_expiry");
    assert_eq!(json_str(&data, "status"), "timeout");

    drop(reader);
    fx.finish().await;
}

#[tokio::test]
async fn agent_events_resume_replays_current_state() {
    // Resume contract: the agent row has no per-event sequence, so ANY
    // reconnect replays every watched agent's current state (cause
    // baseline) — a safe superset the client applies replace-by-agent-id.
    let Some(fx) = Fixture::start("agent-events-resume", RealtimeOptions::default()).await
    else {
        return;
    };
    let workspace = fx
        .seed_workspace("live", fx.organization_id, fx.user_id)
        .await;
    let job_id = fx.seed_build(workspace, fx.organization_id, 1).await;
    let agent = fx.seed_agent(job_id, "agent-a", 0).await;
    fx.hello_from(agent, fx.user_id).await;

    let mut reader = SseReader::new(
        fx.sse_open(
            &format!("/api/v1/workspaces/{workspace}/agent-events"),
            Some(Uuid::now_v7()),
        )
        .await,
    );
    let (_, data) = reader.next_data_frame().await.expect("resume replay");
    assert_eq!(data["agent_id"], agent.to_string());
    assert_eq!(json_str(&data, "cause"), "baseline");
    assert_eq!(json_str(&data, "status"), "connected", "replay carries current state");
    drop(reader);
    fx.finish().await;
}

#[tokio::test]
async fn agent_events_backup_poll_carries_lost_wakes() {
    // Spec 21 section 2.6 applied to the watch: a mutation whose publish
    // is lost still streams within one backup-poll tick.
    let Some(fx) = Fixture::start(
        "agent-events-backup-poll",
        RealtimeOptions {
            backup_poll_interval: Duration::from_millis(200),
            ..RealtimeOptions::default()
        },
    )
    .await else {
        return;
    };
    let workspace = fx
        .seed_workspace("live", fx.organization_id, fx.user_id)
        .await;
    let job_id = fx.seed_build(workspace, fx.organization_id, 1).await;
    let agent = fx.seed_agent(job_id, "agent-a", 0).await;
    let mut reader = SseReader::new(
        fx.sse_open(
            &format!("/api/v1/workspaces/{workspace}/agent-events"),
            None,
        )
        .await,
    );
    let (_, baseline) = reader.next_data_frame().await.expect("baseline");
    assert_eq!(json_str(&baseline, "cause"), "baseline");

    // Row write with NO wake: the pump cannot see it through pubsub.
    sqlx::query(
        "UPDATE workspace_agents
            SET first_connected_at = now(), last_connected_at = now(),
                disconnected_at = NULL, updated_at = now()
          WHERE id = $1",
    )
    .bind(agent)
    .execute(&fx.pool)
    .await
    .expect("silent hello write");
    let (_, data) = reader
        .next_data_frame()
        .await
        .expect("the backup poll delivers the missed wake's event");
    assert_eq!(data["agent_id"], agent.to_string());
    assert_eq!(json_str(&data, "cause"), "hello");
    drop(reader);
    fx.finish().await;
}

#[tokio::test]
async fn agent_events_reauthorizes_every_pass_and_refuses_the_reconnect() {
    // Reconnect revocation and the per-pass re-authorization: access that
    // moves mid-stream ends the stream with a terminal resync, and the
    // next connect is refused exactly like a fresh request would be.
    let Some(fx) = Fixture::start("agent-events-revoke", RealtimeOptions::default()).await else {
        return;
    };
    let workspace = fx
        .seed_workspace("live", fx.organization_id, fx.user_id)
        .await;
    let job_id = fx.seed_build(workspace, fx.organization_id, 1).await;
    let agent = fx.seed_agent(job_id, "agent-a", 0).await;
    let mut reader = SseReader::new(
        fx.sse_open(
            &format!("/api/v1/workspaces/{workspace}/agent-events"),
            None,
        )
        .await,
    );
    reader.next_data_frame().await.expect("baseline");

    // Ownership and organization move away from the watching caller.
    let other_org = Uuid::now_v7();
    let other_user = Uuid::now_v7();
    sqlx::query("INSERT INTO users (id, username, email, status) VALUES ($1, 'bob', 'bob@example.com', 'active')")
        .bind(other_user)
        .execute(&fx.pool)
        .await
        .expect("seed bob");
    sqlx::query("UPDATE workspaces SET owner_id = $2, organization_id = $3 WHERE id = $1")
        .bind(workspace)
        .bind(other_user)
        .bind(other_org)
        .execute(&fx.pool)
        .await
        .expect("move the workspace");
    fx.wake(fx.user_id, agent, "heartbeat").await;

    let resync = reader.next_event_named("resync").await;
    assert_eq!(
        resync["reason"],
        serde_json::json!("workspace-changed"),
        "lost access terminates the stream, it does not keep streaming"
    );
    let status = fx
        .sse_status(&format!("/api/v1/workspaces/{workspace}/agent-events"))
        .await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "the reconnect re-runs connect-time RBAC and is refused"
    );
    fx.finish().await;
}

#[tokio::test]
async fn agent_events_drain_closes_with_terminal_resync() {
    let Some(fx) = Fixture::start("agent-events-drain", RealtimeOptions::default()).await else {
        return;
    };
    let workspace = fx
        .seed_workspace("live", fx.organization_id, fx.user_id)
        .await;
    let mut reader = SseReader::new(
        fx.sse_open(
            &format!("/api/v1/workspaces/{workspace}/agent-events"),
            None,
        )
        .await,
    );
    fx.state.drain.mark_draining();
    fx.state.realtime.registry().close_all();
    let data = reader.next_event_named("resync").await;
    assert_eq!(data["reason"], serde_json::json!("connection-drain"));
    assert!(
        reader.next_frame().await.is_none(),
        "the stream ends after the terminal resync"
    );
    drop(reader);
    fx.finish().await;
}
